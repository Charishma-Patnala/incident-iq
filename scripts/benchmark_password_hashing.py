"""Benchmark IncidentIQ password hashing performance."""

import argparse
import asyncio
import statistics
import sys
from pathlib import Path
from time import perf_counter

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"

sys.path.insert(0, str(BACKEND_DIR))

from app.security.password import (  # noqa: E402
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    MAX_CONCURRENT_HASH_OPERATIONS,
    PasswordService,
)

PASSWORD = "IncidentIQ-Benchmark-Password-123!"


def print_statistics(
    name: str,
    measurements: list[float],
) -> None:
    print(f"\n{name}")
    print("-" * 45)

    print(f"Minimum: {min(measurements):.2f} ms")

    print(f"Maximum: {max(measurements):.2f} ms")

    print(f"Mean: {statistics.mean(measurements):.2f} ms")

    print(f"Median: {statistics.median(measurements):.2f} ms")


async def benchmark_concurrent_hashing(
    service: PasswordService,
    operations: int,
) -> None:
    started_at = perf_counter()

    results = await asyncio.gather(
        *(
            service.hash_password_async(f"{PASSWORD}-{index}")
            for index in range(operations)
        )
    )

    elapsed = perf_counter() - started_at

    if len(results) != operations:
        raise RuntimeError("Unexpected benchmark result count")

    print("\nConcurrent hashing")
    print("-" * 45)

    print(f"Operations: {operations}")
    print(f"Total duration: {elapsed:.3f} seconds")

    print(f"Throughput: {operations / elapsed:.2f} operations/second")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark IncidentIQ Argon2id hashing"
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--concurrent-operations",
        type=int,
        default=8,
    )

    args = parser.parse_args()

    if not 1 <= args.iterations <= 100:
        parser.error("Iterations must be between 1 and 100")

    if not 1 <= args.concurrent_operations <= 100:
        parser.error("Concurrent operations must be between 1 and 100")

    print("IncidentIQ Argon2id Benchmark")
    print("=" * 45)

    print(f"Memory cost: {ARGON2_MEMORY_COST} KiB")
    print(f"Time cost: {ARGON2_TIME_COST}")
    print(f"Parallelism: {ARGON2_PARALLELISM}")

    print(f"Concurrency limit: {MAX_CONCURRENT_HASH_OPERATIONS}")

    service = PasswordService()

    # Warm up before collecting measurements.
    warmup_hash = service.hash_password(PASSWORD)

    if not service.verify_password(
        PASSWORD,
        warmup_hash,
    ):
        raise RuntimeError("Warmup verification failed")

    hash_measurements = []
    verify_measurements = []
    dummy_measurements = []

    for _ in range(args.iterations):
        started_at = perf_counter()

        encoded = service.hash_password(PASSWORD)

        hash_measurements.append((perf_counter() - started_at) * 1_000)

        started_at = perf_counter()

        verified = service.verify_password(
            PASSWORD,
            encoded,
        )

        verify_measurements.append((perf_counter() - started_at) * 1_000)

        if not verified:
            raise RuntimeError("Password verification failed")

        started_at = perf_counter()

        service.verify_dummy_password(PASSWORD)

        dummy_measurements.append((perf_counter() - started_at) * 1_000)

    print_statistics(
        "Password hashing",
        hash_measurements,
    )

    print_statistics(
        "Password verification",
        verify_measurements,
    )

    print_statistics(
        "Dummy verification",
        dummy_measurements,
    )

    asyncio.run(
        benchmark_concurrent_hashing(
            service,
            args.concurrent_operations,
        )
    )

    print("\n[PASS] Benchmark completed")


if __name__ == "__main__":
    main()
