"""Sample bug: ZeroDivisionError in average calculation."""


def calculate_average(numbers: list[int]) -> float:
    total = sum(numbers)
    count = len(numbers)
    # Bug: empty list causes count to be 0, resulting in division by zero
    return total / count


def main() -> None:
    scores: list[int] = []
    average = calculate_average(scores)
    print(f"Average: {average}")


if __name__ == "__main__":
    main()
