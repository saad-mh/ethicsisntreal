import threading
import unittest

from registry import ClientRegistry


class RegistryTests(unittest.TestCase):
    def test_register_and_remove_client(self) -> None:
        registry = ClientRegistry()
        dummy_socket = object()

        self.assertTrue(registry.register_client("alice", dummy_socket))
        self.assertTrue(registry.is_username_online("alice"))
        self.assertIs(registry.get_client_socket("alice"), dummy_socket)

        registry.remove_client("alice")
        self.assertFalse(registry.is_username_online("alice"))
        self.assertIsNone(registry.get_client_socket("alice"))

    def test_duplicate_registration_fails(self) -> None:
        registry = ClientRegistry()
        self.assertTrue(registry.register_client("alice", object()))
        self.assertFalse(registry.register_client("alice", object()))

    def test_concurrent_registration_and_removal(self) -> None:
        registry = ClientRegistry()
        errors: list[str] = []
        errors_lock = threading.Lock()
        user_count = 100

        def register_worker(index: int) -> None:
            username = f"user{index}"
            if not registry.register_client(username, object()):
                with errors_lock:
                    errors.append(username)

        register_threads = [
            threading.Thread(target=register_worker, args=(index,))
            for index in range(user_count)
        ]

        for thread in register_threads:
            thread.start()
        for thread in register_threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(registry.list_online_users()), user_count)

        def remove_worker(username: str) -> None:
            registry.remove_client(username)

        usernames = [f"user{index}" for index in range(user_count)]
        remove_threads = [
            threading.Thread(target=remove_worker, args=(username,))
            for username in usernames
        ]

        for thread in remove_threads:
            thread.start()
        for thread in remove_threads:
            thread.join()

        self.assertEqual(registry.list_online_users(), [])


if __name__ == "__main__":
    unittest.main()
