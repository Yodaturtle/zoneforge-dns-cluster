-- A missing second factor is the normal second step of a sign-in, not a
-- failed attempt.
UPDATE login_events
   SET result = 'challenge', reason = 'second factor requested'
 WHERE result = 'failure' AND reason = 'second factor missing';
