# Fair test on our own Cloud Advisor code

`base` and `head` start as identical copies of three real files from our Cloud Advisor
project (github.com/AnkitaDubeyBITS06/Cloud_Advisor). The review system finds 0 problems
in them as they are.

Planter: edit ONLY the files in `head\agents\` and add 10 mistakes across them.
Leave `base` alone: the difference between base and head is the "pull request" that gets reviewed.
List each mistake in `answers.json`, then follow docs\FAIR_TEST.md to score it:

    python tests\evaluate.py fixtures/pr2
