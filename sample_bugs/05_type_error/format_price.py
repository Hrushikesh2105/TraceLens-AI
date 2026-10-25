"""Sample bug: TypeError when combining incompatible string and float types."""


def calculate_total_price(price: float, tax_rate_str: str) -> float:
    # Bug: attempting to add a float to a string without type conversion
    total = price + tax_rate_str
    return total


def checkout() -> None:
    item_price = 49.99
    tax_input = "0.08"
    final_amount = calculate_total_price(item_price, tax_input)
    print(f"Total Amount: ${final_amount:.2f}")


if __name__ == "__main__":
    checkout()
