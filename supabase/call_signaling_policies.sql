-- CircleUp private call signaling authorization.
-- Applied to project xjeniijdytdqhzbibqym via Supabase SQL execution.
-- Call rooms are private Realtime Broadcast topics:
--   call:user:<user UUID>      recipient-only incoming-call inbox
--   call:dm:<UUID>:<UUID>      accepted DM participants
--   call:group:<group UUID>    current group members

drop policy if exists "CircleUp call channel participants can receive" on realtime.messages;
create policy "CircleUp call channel participants can receive"
on realtime.messages for select to authenticated
using (
  extension in ('broadcast', 'presence')
  and (
    realtime.topic() = 'call:user:' || (select auth.uid())::text
    or (
      realtime.topic() ~ '^call:dm:[0-9a-fA-F-]{36}:[0-9a-fA-F-]{36}$'
      and (select auth.uid())::text in (split_part(realtime.topic(), ':', 3), split_part(realtime.topic(), ':', 4))
      and (
        exists (
          select 1 from public.direct_message_requests r
          where r.status = 'accepted'
            and (
              (r.requester_id::text = split_part(realtime.topic(), ':', 3) and r.recipient_id::text = split_part(realtime.topic(), ':', 4))
              or (r.requester_id::text = split_part(realtime.topic(), ':', 4) and r.recipient_id::text = split_part(realtime.topic(), ':', 3))
            )
        )
        or exists (
          select 1 from public.follows f1
          join public.follows f2 on f2.follower_id = f1.following_id and f2.following_id = f1.follower_id
          where f1.follower_id::text = split_part(realtime.topic(), ':', 3)
            and f1.following_id::text = split_part(realtime.topic(), ':', 4)
        )
      )
    )
    or (
      realtime.topic() ~ '^call:group:[0-9a-fA-F-]{36}$'
      and exists (
        select 1 from public.group_members gm
        where gm.group_id::text = split_part(realtime.topic(), ':', 3)
          and gm.user_id = (select auth.uid())
      )
    )
  )
);

drop policy if exists "CircleUp call participants can send" on realtime.messages;
create policy "CircleUp call participants can send"
on realtime.messages for insert to authenticated
with check (
  extension in ('broadcast', 'presence')
  and (
    (
      realtime.topic() = 'call:user:' || split_part(realtime.topic(), ':', 3)
      and (
        split_part(realtime.topic(), ':', 3) = (select auth.uid())::text
        or exists (
          select 1 from public.direct_message_requests r
          where r.status = 'accepted'
            and (
              (r.requester_id = (select auth.uid()) and r.recipient_id::text = split_part(realtime.topic(), ':', 3))
              or (r.recipient_id = (select auth.uid()) and r.requester_id::text = split_part(realtime.topic(), ':', 3))
            )
        )
        or exists (
          select 1 from public.follows f1
          join public.follows f2 on f2.follower_id = f1.following_id and f2.following_id = f1.follower_id
          where f1.follower_id = (select auth.uid())
            and f1.following_id::text = split_part(realtime.topic(), ':', 3)
        )
        or exists (
          select 1 from public.group_members gm1
          join public.group_members gm2 on gm2.group_id = gm1.group_id
          where gm1.user_id = (select auth.uid())
            and gm2.user_id::text = split_part(realtime.topic(), ':', 3)
        )
      )
    )
    or (
      realtime.topic() ~ '^call:dm:[0-9a-fA-F-]{36}:[0-9a-fA-F-]{36}$'
      and (select auth.uid())::text in (split_part(realtime.topic(), ':', 3), split_part(realtime.topic(), ':', 4))
      and (
        exists (
          select 1 from public.direct_message_requests r
          where r.status = 'accepted'
            and (
              (r.requester_id::text = split_part(realtime.topic(), ':', 3) and r.recipient_id::text = split_part(realtime.topic(), ':', 4))
              or (r.requester_id::text = split_part(realtime.topic(), ':', 4) and r.recipient_id::text = split_part(realtime.topic(), ':', 3))
            )
        )
        or exists (
          select 1 from public.follows f1
          join public.follows f2 on f2.follower_id = f1.following_id and f2.following_id = f1.follower_id
          where f1.follower_id::text = split_part(realtime.topic(), ':', 3)
            and f1.following_id::text = split_part(realtime.topic(), ':', 4)
        )
      )
    )
    or (
      realtime.topic() ~ '^call:group:[0-9a-fA-F-]{36}$'
      and exists (
        select 1 from public.group_members gm
        where gm.group_id::text = split_part(realtime.topic(), ':', 3)
          and gm.user_id = (select auth.uid())
      )
    )
  )
);
