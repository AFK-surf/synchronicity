%% Thin FFI over Erlang ports for the csqlite port program.
%% Each OS port is owned for its entire lifetime by a dedicated lightweight
%% worker process so pooled connections never transfer port ownership
%% (`port_connect`), and callers talk to the worker directly via OTP
%% reply_demonitor aliases (no stale mailbox replies on timeout).
-module(cp_port_ffi).
-export([priv_path/1, open/2, rpc/3, close/1, kill/1, is_alive/1, os_pid/1,
         set_in_tx/2, in_tx/1, pool_call/5, pool_reply/2, on_crash/2]).

priv_path(File) ->
    case code:priv_dir(controlplane) of
        {error, _} ->
            {error, nil};
        Dir ->
            Path = filename:join(Dir, unicode:characters_to_list(File)),
            case filelib:is_regular(Path) of
                true -> {ok, unicode:characters_to_binary(Path)};
                false -> {error, nil}
            end
    end.

open(Exe, Args) ->
    ExeS = unicode:characters_to_list(Exe),
    ArgsS = [unicode:characters_to_list(A) || A <- Args],
    Creator = self(),
    Ref = make_ref(),
    Worker = spawn(fun() ->
        process_flag(trap_exit, true),
        CreatorRef = erlang:monitor(process, Creator),
        try open_port({spawn_executable, ExeS},
                      [{packet, 4}, binary, use_stdio, exit_status, {args, ArgsS}]) of
            Port ->
                %% Keep Port linked to Worker: exit(Worker, kill) immediately
                %% closes the port and terminates csqlite, while trap_exit lets
                %% a dying child turn into a clean {error, closed} RPC reply.
                PortRef = erlang:monitor(port, Port),
                TxFlag = atomics:new(1, []),
                Creator ! {Ref, {ok, {self(), TxFlag}}},
                worker_loop(Port, PortRef, CreatorRef)
        catch
            error:_ ->
                Creator ! {Ref, {error, nil}}
        end
    end),
    Mon = erlang:monitor(process, Worker),
    Result =
        receive
            {Ref, Res} -> Res;
            {'DOWN', Mon, process, Worker, _} -> {error, nil}
        end,
    erlang:demonitor(Mon, [flush]),
    Result.

worker_loop(Port, PortRef, CreatorRef) ->
    receive
        {rpc, ReplyAlias, Payload} ->
            case forward_rpc(Port, PortRef, Payload) of
                {ok, Bin} ->
                    ReplyAlias ! {cp_rpc_reply, ReplyAlias, {ok, Bin}},
                    worker_loop(Port, PortRef, CreatorRef);
                closed ->
                    ReplyAlias ! {cp_rpc_reply, ReplyAlias, {error, closed}},
                    safe_port_close(Port),
                    ok
            end;
        {os_pid, ReplyAlias} ->
            Pid = case erlang:port_info(Port, os_pid) of
                {os_pid, P} -> P;
                _ -> 0
            end,
            ReplyAlias ! {cp_os_pid, ReplyAlias, Pid},
            worker_loop(Port, PortRef, CreatorRef);
        close ->
            safe_port_close(Port),
            ok;
        {'DOWN', CreatorRef, process, _, _} ->
            safe_port_close(Port),
            ok;
        {Port, {exit_status, _}} ->
            ok;
        {'EXIT', Port, _} ->
            ok;
        {'DOWN', PortRef, port, _, _} ->
            ok
    end.

safe_port_close(Port) ->
    try
        erlang:port_close(Port)
    catch
        _:_ -> ok
    end.

forward_rpc(Port, PortRef, Payload) ->
    try port_command(Port, Payload) of
        true ->
            receive
                {Port, {data, Bin}} -> {ok, Bin};
                {Port, {exit_status, _}} -> closed;
                {'DOWN', PortRef, port, _, _} -> closed;
                {'EXIT', Port, _} -> closed
            end
    catch
        error:badarg -> closed
    end.

rpc({Worker, _TxFlag}, Payload, TimeoutMs) ->
    Alias = erlang:monitor(process, Worker, [{alias, reply_demonitor}]),
    Worker ! {rpc, Alias, Payload},
    receive
        {cp_rpc_reply, Alias, Result} ->
            Result;
        {'DOWN', Alias, process, Worker, _} ->
            {error, closed}
    after TimeoutMs ->
        erlang:unalias(Alias),
        erlang:demonitor(Alias, [flush]),
        %% Kill the worker so BEAM closes the port immediately: a late reply
        %% can never desync the next query on this connection.
        exit(Worker, kill),
        receive
            {cp_rpc_reply, Alias, _} -> ok
        after 0 ->
            ok
        end,
        {error, timeout}
    end.

close({Worker, _TxFlag}) ->
    Worker ! close,
    nil.

kill({Worker, _TxFlag}) ->
    exit(Worker, kill),
    nil.

is_alive({Worker, _TxFlag}) ->
    erlang:is_process_alive(Worker).

set_in_tx({_Worker, TxFlag}, true) ->
    atomics:put(TxFlag, 1, 1),
    nil;
set_in_tx({_Worker, TxFlag}, false) ->
    atomics:put(TxFlag, 1, 0),
    nil.

in_tx({_Worker, TxFlag}) ->
    atomics:get(TxFlag, 1) =:= 1.

os_pid({Worker, _TxFlag}) ->
    Alias = erlang:monitor(process, Worker, [{alias, reply_demonitor}]),
    Worker ! {os_pid, Alias},
    receive
        {cp_os_pid, Alias, Pid} ->
            Pid;
        {'DOWN', Alias, process, Worker, _} ->
            0
    after 1000 ->
        erlang:unalias(Alias),
        erlang:demonitor(Alias, [flush]),
        receive
            {cp_os_pid, Alias, _} -> ok
        after 0 ->
            ok
        end,
        0
    end.

%% Direct alias-based pool checkout: zero proxy process, zero stale replies
%% in the caller's mailbox on timeout or pool crash.
pool_call(Owner, Name, MakeMsg, ReqId, TimeoutMs) ->
    Alias = erlang:monitor(process, Owner, [{alias, reply_demonitor}]),
    Owner ! {Name, MakeMsg(self(), Alias, ReqId)},
    receive
        {cp_pool_reply, Alias, Result} ->
            Result;
        {'DOWN', Alias, process, Owner, _} ->
            {error, connection_closed}
    after TimeoutMs ->
        erlang:unalias(Alias),
        erlang:demonitor(Alias, [flush]),
        receive
            {cp_pool_reply, Alias, _} -> ok
        after 0 ->
            ok
        end,
        {error, rpc_timeout}
    end.

pool_reply(Alias, Result) ->
    Alias ! {cp_pool_reply, Alias, Result},
    nil.

%% Runs `Work`, invoking `Cleanup` only if `Work` raises/exits/throws,
%% then re-raising with the exact original stacktrace.
on_crash(Cleanup, Work) ->
    try
        Work()
    catch
        Class:Reason:Stack ->
            try Cleanup() catch _:_ -> ok end,
            erlang:raise(Class, Reason, Stack)
    end.
