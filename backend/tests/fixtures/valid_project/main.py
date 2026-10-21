"""Valid sample main module."""
from utils import add_numbers


def run() -> int:
    result = add_numbers(10, 20)
    return result


if __name__ == "__main__":
    print(run())
