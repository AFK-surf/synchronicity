%% Test-only helpers: unique temp database paths, killing the csqlite
%% OS process out from under a connection for the crash-isolation test,
%% and a one-session SMTP server that hands back what the client said.
-module(test_ffi).
-export([tmp_db/0, kill9/1, rename/2, udp_roundtrip/2, http_get/2]).
-export([smtp_listen/0, smtp_transcript/0]).
-export([abandon_pool_checkout/2, suspend_proc/1, resume_proc/1, port_has_os_pid/1,
         run_isolated_tests/0]).

%% Runs every discovered `*_test/0` (and `*_test_/0` generator) sequentially
%% in its own spawned EUnit process while keeping `gleeunit_progress` output.
%% Per-test process exit triggers `pool.start`'s owner monitor and
%% `cp_port_ffi`'s creator monitor immediately after each test instead of
%% accumulating hundreds of csqlite processes and pipe fds across the suite
%% (which otherwise hits OpenBSD's `ulimit -n 1024` / `ulimit -p 512`).
run_isolated_tests() ->
    Files = filelib:wildcard("**/*.{erl,gleam}", "test"),
    Mods = lists:usort([
        begin
            S = case lists:suffix(".gleam", F) of
                true ->
                    Base = lists:sublist(F, length(F) - 6),
                    lists:flatten(string:replace(Base, "/", "@", all));
                false ->
                    filename:basename(F, ".erl")
            end,
            list_to_atom(S)
        end || F <- Files
    ]),
    Tests = lists:append([
        case code:ensure_loaded(Mod) of
            {module, Mod} ->
                lists:filtermap(fun
                    ({Fun, 0}) ->
                        Name = atom_to_list(Fun),
                        case {lists:suffix("_test", Name), lists:suffix("_test_", Name)} of
                            {true, _} -> {true, {spawn, {Mod, Fun}}};
                            {_, true} -> {true, {spawn, {generator, Mod, Fun}}};
                            _ -> false
                        end;
                    (_) ->
                        false
                end, Mod:module_info(exports));
            {error, Reason} ->
                io:format(standard_error,
                          "failed to load test module ~p: ~p~n",
                          [Mod, Reason]),
                erlang:halt(1)
        end || Mod <- Mods
    ]),
    case Tests of
        [] ->
            io:format(standard_error, "no test functions discovered under test/~n", []),
            erlang:halt(1);
        _ ->
            ok
    end,
    Options = [
        verbose,
        no_tty,
        {report, {gleeunit_progress, [{colored, true}]}},
        {scale_timeouts, 10}
    ],
    Code = case eunit:test(Tests, Options) of
        ok -> 0;
        _ -> 1
    end,
    erlang:halt(Code).

port_has_os_pid(OsPid) when is_integer(OsPid), OsPid > 0 ->
    lists:any(fun(P) ->
        case erlang:port_info(P, os_pid) of
            {os_pid, OsPid} -> true;
            _ -> false
        end
    end, erlang:ports());
port_has_os_pid(_) ->
    false.

suspend_proc(Pid) ->
    true = erlang:suspend_process(Pid),
    nil.

resume_proc(Pid) ->
    true = erlang:resume_process(Pid),
    nil.

%% Suspend only the test pool, wait for a real request to reach its
%% mailbox, then kill that requester before any ownership transfer.
abandon_pool_checkout(Dispatcher, Request) ->
    true = erlang:suspend_process(Dispatcher),
    {Borrower, Ref} = spawn_monitor(Request),
    try
        await_pool_checkout(Dispatcher, Borrower, 200),
        exit(Borrower, kill),
        receive
            {'DOWN', Ref, process, Borrower, killed} -> nil
        after 1000 -> error(borrower_did_not_exit)
        end
    after
        exit(Borrower, kill),
        erlang:demonitor(Ref, [flush]),
        erlang:resume_process(Dispatcher)
    end.

await_pool_checkout(_Dispatcher, _Borrower, 0) ->
    error(checkout_not_queued);
await_pool_checkout(Dispatcher, Borrower, Attempts) ->
    {messages, Messages} = process_info(Dispatcher, messages),
    case lists:any(fun
        ({_, {checkout, Caller, _, _}}) when Caller == Borrower -> true;
        (_) -> false
    end, Messages) of
        true -> ok;
        false ->
            timer:sleep(5),
            await_pool_checkout(Dispatcher, Borrower, Attempts - 1)
    end.

tmp_db() ->
    %% unique_integer is only unique within one VM run; the wall clock keeps
    %% names from colliding with leftovers of earlier (crashed) runs.
    N = erlang:unique_integer([positive]),
    T = erlang:system_time(microsecond),
    Dir = filename:basedir(user_cache, "controlplane-tests"),
    ok = filelib:ensure_path(Dir),
    Name = io_lib:format("db-~B-~B.sqlite", [T, N]),
    unicode:characters_to_binary(filename:join(Dir, Name)).

kill9(OsPid) ->
    _ = os:cmd("kill -9 " ++ integer_to_list(OsPid)),
    nil.

rename(From, To) ->
    ok = file:rename(From, To),
    nil.

%% Serve exactly one SMTP session on an ephemeral port and remember the
%% client's half of it. `smtp_listen` returns the port to send to;
%% `smtp_transcript` then waits for the session to end and returns every
%% line the client sent, envelope commands and message alike.
smtp_listen() ->
    {ok, Listen} = gen_tcp:listen(0, [binary, {active, false},
                                      {reuseaddr, true}, {packet, line}]),
    {ok, Port} = inet:port(Listen),
    Caller = self(),
    _ = spawn(fun() -> Caller ! {smtp_transcript, smtp_serve(Listen)} end),
    Port.

smtp_transcript() ->
    receive
        {smtp_transcript, Transcript} -> Transcript
    after 5000 -> <<"no session">>
    end.

smtp_serve(Listen) ->
    {ok, Socket} = gen_tcp:accept(Listen, 5000),
    ok = gen_tcp:send(Socket, "220 test ESMTP\r\n"),
    Lines = smtp_dialogue(Socket, [], command),
    gen_tcp:close(Socket),
    gen_tcp:close(Listen),
    iolist_to_binary(Lines).

smtp_dialogue(Socket, Said, body) ->
    case gen_tcp:recv(Socket, 0, 5000) of
        {ok, <<".\r\n">> = Line} ->
            smtp_reply(Socket, "250 queued"),
            smtp_dialogue(Socket, [Line | Said], command);
        {ok, Line} ->
            smtp_dialogue(Socket, [Line | Said], body);
        {error, _} ->
            lists:reverse(Said)
    end;
smtp_dialogue(Socket, Said, command) ->
    case gen_tcp:recv(Socket, 0, 5000) of
        {ok, Line} ->
            Next = [Line | Said],
            %% No STARTTLS and no AUTH on offer: this listener exists to
            %% record an envelope, not to be a relay.
            case string:uppercase(binary:part(Line, 0, min(4, byte_size(Line)))) of
                <<"EHLO">> ->
                    smtp_reply(Socket, "250-test greets you\r\n250 8BITMIME"),
                    smtp_dialogue(Socket, Next, command);
                <<"DATA">> ->
                    smtp_reply(Socket, "354 go ahead"),
                    smtp_dialogue(Socket, Next, body);
                <<"QUIT">> ->
                    smtp_reply(Socket, "221 bye"),
                    lists:reverse(Next);
                _ ->
                    smtp_reply(Socket, "250 ok"),
                    smtp_dialogue(Socket, Next, command)
            end;
        {error, _} ->
            lists:reverse(Said)
    end.

smtp_reply(Socket, Text) ->
    ok = gen_tcp:send(Socket, [Text, "\r\n"]).

%% One HTTP/1.1 GET over raw TCP, read until the server closes or five
%% seconds pass in silence: the wire itself, head and body, as a client
%% would see it — for asserting what a streamed response really carries
%% rather than what a client library made of it — and whether the server
%% closed, told apart from a server that merely went quiet.
http_get(Port, Path) ->
    {ok, S} = gen_tcp:connect({127, 0, 0, 1}, Port,
                              [binary, {active, false}, {packet, raw}], 5000),
    ok = gen_tcp:send(S, ["GET ", Path, " HTTP/1.1\r\nHost: localhost\r\n\r\n"]),
    {Wire, Closed} = http_drain(S, []),
    gen_tcp:close(S),
    {Wire, Closed}.

http_drain(S, Acc) ->
    case gen_tcp:recv(S, 0, 5000) of
        {ok, Data} -> http_drain(S, [Data | Acc]);
        {error, closed} -> {iolist_to_binary(lists:reverse(Acc)), true};
        {error, _} -> {iolist_to_binary(lists:reverse(Acc)), false}
    end.

udp_roundtrip(Port, Packet) ->
    {ok, S} = gen_udp:open(0, [binary, {active, false}]),
    ok = gen_udp:send(S, {127, 0, 0, 1}, Port, Packet),
    R = case gen_udp:recv(S, 0, 2000) of
            {ok, {_, _, Resp}} -> {ok, Resp};
            {error, _} -> {error, nil}
        end,
    gen_udp:close(S),
    R.
