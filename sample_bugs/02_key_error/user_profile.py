"""Sample bug: KeyError when retrieving optional dictionary key."""


def get_user_email(user_data: dict[str, str]) -> str:
    # Bug: accessing missing key 'email' directly instead of using .get()
    return user_data["email"].lower()


def display_profile() -> None:
    profile = {
        "id": "usr_1001",
        "name": "Jane Doe",
    }
    email = get_user_email(profile)
    print(f"User email: {email}")


if __name__ == "__main__":
    display_profile()
