"""Sample bug: IndexError when accessing element beyond list boundaries."""


def get_first_and_last_items(items: list[str]) -> tuple[str, str]:
    first_item = items[0]
    # Bug: assuming list has at least two elements; if items has only 1 item, index 1 raises IndexError
    second_item = items[1]
    return first_item, second_item


def process_queue() -> None:
    pending_tasks = ["task_init"]
    primary, secondary = get_first_and_last_items(pending_tasks)
    print(f"Processing: {primary}, {secondary}")


if __name__ == "__main__":
    process_queue()
