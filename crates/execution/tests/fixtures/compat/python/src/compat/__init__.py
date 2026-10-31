"""What a small project's build and tests do: threads, processes, a file."""

import concurrent.futures


def word_count(text):
    return len(text.split())


def parallel_sum(values):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        half = len(values) // 2
        return sum(pool.map(sum, [values[:half], values[half:]]))


def square(value):
    return value * value
