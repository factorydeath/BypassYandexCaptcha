"""Mint a large batch from synchronous code, then use the tokens.

`SyncSolver` keeps the event loop, the HTTP session and the PoW worker pool
alive between calls, so the per-token overhead is just the two HTTP requests.

    python examples/sync_client.py
"""

from yandexcaptcha import ChallengeRequiredError, SyncSolver

URL = "https://cafe-fishka.ru/"
COUNT = 20
CONCURRENCY = 10


def main() -> None:
    with SyncSolver(URL) as client:
        print(f"discovered: {client.discover().sitekey}")

        results = client.solve_many(COUNT, concurrency=CONCURRENCY)

        tokens = []
        for index, result in enumerate(results, start=1):
            if isinstance(result, ChallengeRequiredError):
                print(f"{index:02d} challenge: {result.kind} — change egress IP")
            elif isinstance(result, BaseException):
                print(f"{index:02d} error: {type(result).__name__}: {result}")
            else:
                tokens.append(result.token)
                print(f"{index:02d} {result.elapsed * 1000:5.0f} ms  {result.token[:32]}…")

        print(f"\n{len(tokens)}/{COUNT} tokens")
        if tokens:
            # Hand each token to the target API, e.g.
            #   requests.post(api_url, json={"recaptchaToken": token})
            print(f"example token: {tokens[0][:40]}…")


if __name__ == "__main__":
    main()
