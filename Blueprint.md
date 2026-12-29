## Situation: 
During a security incident, evidence such as logs and file
details is scattered. Checking it by hand is slow, it's easy to miss
suspicious activity, and it's hard to show the files weren't changed.

## Task:
Build a simple, beginner-level Python command-line tool that checks
evidence integrity, gathers key artifacts, and highlights what to
investigate first.

## Action:
I will calculate SHA-256 hashes, collect file metadata, parse
Linux auth logs, flag repeated failed logins, build a timeline, and
generate an HTML or CSV report. I will use only made-up or public
practice data.

## Expected result:
One command produces a clear report with file hashes,
a timeline of events, and flagged activity, so an analyst can start
investigating sooner.

