def add(a: int, b: int) -> int:
    return a + b


def average(values: list[int]) -> float:
    return sum(values) / len(values) if values else 0.0
