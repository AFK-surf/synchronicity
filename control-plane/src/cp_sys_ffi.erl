-module(cp_sys_ffi).
-export([mailbox_len/0, unique_id/0, send_named/3,
         argv/0, priv_dir/1]).

priv_dir(Sub) ->
    case code:priv_dir(controlplane) of
        {error, _} ->
            {error, nil};
        Dir ->
            Path = filename:join(Dir, unicode:characters_to_list(Sub)),
            case filelib:is_dir(Path) of
                true -> {ok, unicode:characters_to_binary(Path)};
                false -> {error, nil}
            end
    end.

%% How many messages are sitting unread in the calling process's mailbox.
%%
%% For asserting that a request abandons no reply subject: an answer nothing
%% receives is invisible to every ordinary test, and accumulates in whichever
%% long-lived process did the asking until that connection closes.
mailbox_len() ->
    {message_queue_len, N} = erlang:process_info(self(), message_queue_len),
    N.

unique_id() ->
    erlang:unique_integer([positive]).

%% Sends an actor message tagged with its registered Name directly to a
%% specific OwnerPid. Unlike sending via a registered name, sending to a Pid
%% never throws badarg if the process died and cannot cross into a restarted
%% generation that re-registered the same name.
send_named(Pid, Name, Msg) ->
    Pid ! {Name, Msg},
    nil.


argv() ->
    [unicode:characters_to_binary(A) || A <- init:get_plain_arguments()].

