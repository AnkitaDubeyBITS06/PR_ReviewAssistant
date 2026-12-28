import asyncio, sys
from .workflow import run


def ask(body):
    print(body)
    return input("\nPost this comment? [y/N] ").strip().lower() == "y"


if len(sys.argv) > 1:
    pr = sys.argv[1]
else:
    pr = input("Which pull request do you want to review? (for example fixtures/pr1): ")

asyncio.run(run(pr, ask))
