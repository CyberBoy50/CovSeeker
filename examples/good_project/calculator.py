"""Small calculator module — the 'good' example: tested, no security smells."""


def add(a, b):
    return a + b


def subtract(a, b):
    return a - b


def multiply(a, b):
    return a * b


def divide(a, b):
    if b == 0:
        raise ValueError("division by zero")
    return a / b


def average(numbers):
    if not numbers:
        raise ValueError("average of an empty list")
    return sum(numbers) / len(numbers)


def clamp(value, low, high):
    if value < low:
        return low
    if value > high:
        return high
    return value
