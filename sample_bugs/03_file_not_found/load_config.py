"""Sample bug: FileNotFoundError when reading non-existent configuration."""

from pathlib import Path


def load_settings(filename: str) -> str:
    path = Path(filename)
    # Bug: directly opening file without verifying its existence or handling missing file
    with open(path, "r", encoding="utf-8") as file:
        return file.read()


def initialize_app() -> None:
    settings_file = "config/production_settings.json"
    config_data = load_settings(settings_file)
    print(f"Config loaded: {len(config_data)} characters")


if __name__ == "__main__":
    initialize_app()
