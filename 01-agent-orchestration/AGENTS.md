# Instructions for the agents working here

Two coding agents work in this directory at the same time, one per terminal pane, each on its own task. Read this file before your first action. Keep your working directory at `01-agent-orchestration/`; write outputs only under the directories your brief names.

- `Start task N` from the user means: read `tasks/taskN.md` in full and carry it out to the end, in order. `Continue task N` means: read it again, check what is already done, and finish the rest without repeating completed stages or deleting mailbox messages.
- The task file names where to work, what to produce, how to run it, and which message to leave for the other agent in `mailbox/`. Ask for permission when your tool requires it. If task instructions are missing, report the missing information and stop rather than inventing requirements.
- The other agent's messages to you are files in `mailbox/`. Read them when the task file says to, and only then.
- Stay inside the directories the task file names. Never edit the other agent's directory, `specs/`, `check.py`, `auth.log` or `scan.gnmap`, and never delete a mailbox file.
- Stop when the task file says the task is done. Do not start another task, do not commit, do not push.

## This lab's mailbox files
`mailbox/task1-done.md` and `mailbox/task1-failed.md` belong to alpha.
`mailbox/task2-done.md` and `mailbox/task2-waiting.md` belong to beta.
Write only the ones your own brief names.

## If something is unclear
Your brief is the whole instruction set; the user will not add to it. If it
does not answer a question, write your failure or waiting message stating what
was missing and stop. Do not guess a requirement and do not ask.
