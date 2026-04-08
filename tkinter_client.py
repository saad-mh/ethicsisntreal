"""Tkinter UI client for the secure TLS chat project.

This module keeps presentation concerns in the UI layer while reusing the
existing socket/TLS protocol logic from SecureChatClient.
"""

from __future__ import annotations

import queue
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any

from auth_utils import normalize_username
from client import (
    BROADCAST_RECIPIENT,
    DEFAULT_BUFFER_SIZE,
    DEFAULT_HOST,
    DEFAULT_PORT,
    SecureChatClient,
    is_broadcast_recipient,
)

DEFAULT_CA_CERT_PATH = "cert.pem"
DEFAULT_SERVER_KEY_PATH = "key.pem"
UI_EVENT_POLL_INTERVAL_MS = 100


class SecureChatTkinterUI:
    """Build and manage the Tkinter client experience."""

    def __init__(self, root_window: tk.Tk) -> None:
        self.root_window = root_window
        self.root_window.title("Secure Chat Client")
        self.root_window.geometry("900x600")

        self.server_ip_var = tk.StringVar(value=DEFAULT_HOST)
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.recipient_var = tk.StringVar()
        self.message_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Disconnected")

        self.chat_client: SecureChatClient | None = None
        self.ui_event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.ui_loop_running = True

        self.build_connection_panel()
        self.build_chat_panel()
        self.set_connected_state(False)

        self.root_window.protocol("WM_DELETE_WINDOW", self.on_window_close)
        self.receive_messages_loop()

    def build_connection_panel(self) -> None:
        """Create server/auth controls and connect-disconnect buttons."""
        connection_frame = ttk.LabelFrame(self.root_window, text="Connection")
        connection_frame.pack(fill="x", padx=10, pady=10)

        ttk.Label(connection_frame, text="Server IP").grid(row=0, column=0, padx=6, pady=6, sticky="w")
        self.server_ip_entry = ttk.Entry(connection_frame, textvariable=self.server_ip_var, width=18)
        self.server_ip_entry.grid(row=0, column=1, padx=6, pady=6, sticky="w")

        ttk.Label(connection_frame, text="Port").grid(row=0, column=2, padx=6, pady=6, sticky="w")
        self.port_entry = ttk.Entry(connection_frame, textvariable=self.port_var, width=10)
        self.port_entry.grid(row=0, column=3, padx=6, pady=6, sticky="w")

        ttk.Label(connection_frame, text="Username").grid(row=0, column=4, padx=6, pady=6, sticky="w")
        self.username_entry = ttk.Entry(connection_frame, textvariable=self.username_var, width=14)
        self.username_entry.grid(row=0, column=5, padx=6, pady=6, sticky="w")

        ttk.Label(connection_frame, text="Password").grid(row=0, column=6, padx=6, pady=6, sticky="w")
        self.password_entry = ttk.Entry(connection_frame, textvariable=self.password_var, show="*", width=14)
        self.password_entry.grid(row=0, column=7, padx=6, pady=6, sticky="w")

        self.connect_button = ttk.Button(connection_frame, text="Connect", command=self.connect_to_server)
        self.connect_button.grid(row=0, column=8, padx=6, pady=6)

        self.disconnect_button = ttk.Button(connection_frame, text="Disconnect", command=self.disconnect_from_server)
        self.disconnect_button.grid(row=0, column=9, padx=6, pady=6)

        self.list_users_button = ttk.Button(connection_frame, text="Refresh Users", command=self.request_online_users)
        self.list_users_button.grid(row=0, column=10, padx=6, pady=6)

        status_frame = ttk.Frame(connection_frame)
        status_frame.grid(row=1, column=0, columnspan=11, sticky="we", padx=6, pady=(0, 6))
        ttk.Label(status_frame, text="Status:").pack(side="left")
        ttk.Label(status_frame, textvariable=self.status_var).pack(side="left", padx=(5, 0))

        connection_frame.columnconfigure(11, weight=1)

    def build_chat_panel(self) -> None:
        """Create recipient selector, scrollable display, and message input area."""
        chat_frame = ttk.LabelFrame(self.root_window, text="Chat")
        chat_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        recipient_frame = ttk.Frame(chat_frame)
        recipient_frame.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(recipient_frame, text="Recipient").pack(side="left")
        self.recipient_entry = ttk.Entry(recipient_frame, textvariable=self.recipient_var, width=20)
        self.recipient_entry.pack(side="left", padx=(6, 12))
        ttk.Label(recipient_frame, text=f"Use {BROADCAST_RECIPIENT} to broadcast").pack(side="left")

        self.clear_system_button = ttk.Button(
            recipient_frame,
            text="Clear System",
            command=self.clear_system_messages,
        )
        self.clear_system_button.pack(side="right")

        self.chat_display_text = tk.Text(chat_frame, wrap="word", state="disabled", height=20)
        self.chat_display_text.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(4, 8))

        self.chat_scrollbar = ttk.Scrollbar(chat_frame, orient="vertical", command=self.chat_display_text.yview)
        self.chat_scrollbar.pack(side="left", fill="y", padx=(0, 8), pady=(4, 8))
        self.chat_display_text.configure(yscrollcommand=self.chat_scrollbar.set)
        self.chat_display_text.tag_configure("system_message", foreground="#666666")
        self.chat_display_text.tag_configure("error_message", foreground="#B00020")

        input_frame = ttk.Frame(self.root_window)
        input_frame.pack(fill="x", padx=10, pady=(0, 10))

        self.message_entry = ttk.Entry(input_frame, textvariable=self.message_var)
        self.message_entry.pack(side="left", fill="x", expand=True)
        self.message_entry.bind("<Return>", self.on_enter_pressed)

        self.send_button = ttk.Button(input_frame, text="Send", command=self.send_message)
        self.send_button.pack(side="left", padx=(8, 0))

    def connect_to_server(self) -> None:
        """Validate form inputs, then connect/authenticate over TLS."""
        if self.chat_client is not None and self.chat_client.is_connected:
            self.status_var.set("Already connected")
            return

        host, port, username, password = self.read_connection_inputs()
        if host is None:
            return

        if not self.validate_tls_files_exist():
            return

        self.chat_client = SecureChatClient(
            host=host,
            port=port,
            username=username,
            password=password,
            buffer_size=DEFAULT_BUFFER_SIZE,
            ca_cert_file=DEFAULT_CA_CERT_PATH,
            insecure_localhost=False,
            on_status=self.on_status_event,
            on_chat=self.on_chat_event,
            on_user_list=self.on_user_list_event,
            on_error=self.on_error_event,
            on_disconnect=self.on_disconnect_event,
        )

        is_connected = self.chat_client.connect_to_server()
        if not is_connected:
            self.status_var.set("Connection failed")
            self.chat_client = None
            return

        self.set_connected_state(True)
        self.status_var.set(f"Connected as {normalize_username(username)}")
        self.update_chat_display("[SYSTEM] Connected successfully.", tag="system_message")
        self.request_online_users()

    def disconnect_from_server(self) -> None:
        """Disconnect the active client and reset UI controls."""
        if self.chat_client is not None:
            self.chat_client.disconnect_from_server()
            self.chat_client = None

        self.set_connected_state(False)
        self.status_var.set("Disconnected")
        self.update_chat_display("[SYSTEM] Disconnected from server.", tag="system_message")

    def send_message(self) -> None:
        """Send one chat message to the selected recipient."""
        if self.chat_client is None or not self.chat_client.is_connected:
            messagebox.showwarning("Not Connected", "Connect to the server before sending messages.")
            return

        recipient = self.recipient_var.get().strip()
        message_body = self.message_var.get().strip()

        if not recipient:
            messagebox.showwarning("Recipient Required", "Enter a recipient username before sending.")
            return

        if not message_body:
            messagebox.showwarning("Message Required", "Enter a message before sending.")
            return

        message_sent = self.chat_client.send_message_to_recipient(recipient=recipient, body=message_body)
        if not message_sent:
            self.status_var.set("Message send failed")
            return

        timestamp = SecureChatClient.current_timestamp_iso()
        normalized_recipient = normalize_username(recipient)
        if is_broadcast_recipient(normalized_recipient):
            normalized_recipient = BROADCAST_RECIPIENT
        self.update_chat_display(f"[{timestamp}] you -> {normalized_recipient}: {message_body}")
        self.message_var.set("")

    def receive_messages_loop(self) -> None:
        """Drain queued network events and update widgets on the Tk thread."""
        if not self.ui_loop_running:
            return

        while True:
            try:
                event_type, payload = self.ui_event_queue.get_nowait()
            except queue.Empty:
                break

            self.handle_ui_event(event_type, payload)

        self.root_window.after(UI_EVENT_POLL_INTERVAL_MS, self.receive_messages_loop)

    def update_chat_display(self, text_line: str, tag: str | None = None) -> None:
        """Append one line to the scrollable chat output."""
        self.chat_display_text.configure(state="normal")
        if tag is None:
            self.chat_display_text.insert("end", f"{text_line}\n")
        else:
            self.chat_display_text.insert("end", f"{text_line}\n", tag)
        self.chat_display_text.see("end")
        self.chat_display_text.configure(state="disabled")

    def clear_system_messages(self) -> None:
        """Remove system/error lines while preserving chat conversation lines."""
        self.chat_display_text.configure(state="normal")
        for tag_name in ("system_message", "error_message"):
            ranges = self.chat_display_text.tag_ranges(tag_name)
            for index in range(len(ranges) - 1, -1, -2):
                start_index = ranges[index - 1]
                end_index = ranges[index]
                self.chat_display_text.delete(start_index, end_index)
        self.chat_display_text.configure(state="disabled")

    def handle_ui_event(self, event_type: str, payload: Any) -> None:
        """Map network events to concrete UI updates."""
        if event_type == "status":
            message_text = str(payload)
            self.status_var.set(message_text)
            self.update_chat_display(f"[SYSTEM] {message_text}", tag="system_message")
            return

        if event_type == "chat":
            sender, body, timestamp = payload
            self.update_chat_display(f"[{timestamp}] {sender}: {body}")
            return

        if event_type == "users":
            users = payload
            users_text = ", ".join(users) if users else "No users online"
            self.status_var.set(f"Online users: {users_text}")
            self.update_chat_display(f"[SYSTEM] Online users: {users_text}", tag="system_message")
            return

        if event_type == "error":
            code, message_text, details = payload
            if details:
                error_line = f"[ERROR {code}] {message_text} - {details}"
            else:
                error_line = f"[ERROR {code}] {message_text}"
            self.status_var.set(error_line)
            self.update_chat_display(error_line, tag="error_message")
            return

        if event_type == "disconnect":
            self.set_connected_state(False)
            self.status_var.set(str(payload))
            self.update_chat_display(f"[SYSTEM] {payload}", tag="system_message")
            self.chat_client = None

    def request_online_users(self) -> None:
        """Request the latest online user list from the server."""
        if self.chat_client is None or not self.chat_client.is_connected:
            return
        self.chat_client.request_user_list()

    def read_connection_inputs(self) -> tuple[str | None, int, str, str]:
        """Read and validate connection fields from UI controls."""
        host = self.server_ip_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()

        if not host:
            messagebox.showwarning("Server IP Required", "Enter a server IP address.")
            return None, 0, "", ""

        if not username:
            messagebox.showwarning("Username Required", "Enter a username.")
            return None, 0, "", ""

        if not password:
            messagebox.showwarning("Password Required", "Enter a password.")
            return None, 0, "", ""

        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showwarning("Invalid Port", "Port must be a valid integer.")
            return None, 0, "", ""

        if port <= 0 or port > 65535:
            messagebox.showwarning("Invalid Port", "Port must be between 1 and 65535.")
            return None, 0, "", ""

        return host, port, username, password

    def validate_tls_files_exist(self) -> bool:
        """Ensure expected TLS assets are present in the project root.

        The GUI client validates server certs using cert.pem.
        key.pem is checked here because the assignment expects both TLS files in root.
        """
        missing_paths: list[str] = []
        for file_path in (DEFAULT_CA_CERT_PATH, DEFAULT_SERVER_KEY_PATH):
            if not Path(file_path).exists():
                missing_paths.append(file_path)

        if not missing_paths:
            return True

        missing_display = ", ".join(missing_paths)
        messagebox.showerror("Missing TLS Files", f"Required TLS file(s) not found: {missing_display}")
        return False

    def set_connected_state(self, connected: bool) -> None:
        """Enable and disable widgets according to connection state."""
        connect_state = "disabled" if connected else "normal"
        disconnect_state = "normal" if connected else "disabled"
        chat_state = "normal" if connected else "disabled"

        self.connect_button.configure(state=connect_state)
        self.disconnect_button.configure(state=disconnect_state)
        self.list_users_button.configure(state=disconnect_state)
        self.server_ip_entry.configure(state=connect_state)
        self.port_entry.configure(state=connect_state)
        self.username_entry.configure(state=connect_state)
        self.password_entry.configure(state=connect_state)
        self.recipient_entry.configure(state=chat_state)
        self.message_entry.configure(state=chat_state)
        self.send_button.configure(state=chat_state)

    def on_enter_pressed(self, _event: tk.Event[Any]) -> str:
        """Handle Enter key in message input."""
        self.send_message()
        return "break"

    def on_status_event(self, message_text: str) -> None:
        self.ui_event_queue.put(("status", message_text))

    def on_chat_event(self, sender: str, body: str, timestamp: str) -> None:
        self.ui_event_queue.put(("chat", (sender, body, timestamp)))

    def on_user_list_event(self, users: list[str]) -> None:
        self.ui_event_queue.put(("users", users))

    def on_error_event(self, code: str, message_text: str, details: str) -> None:
        self.ui_event_queue.put(("error", (code, message_text, details)))

    def on_disconnect_event(self, reason_text: str) -> None:
        self.ui_event_queue.put(("disconnect", reason_text))

    def on_window_close(self) -> None:
        """Close sockets first, then tear down Tk root."""
        self.ui_loop_running = False
        if self.chat_client is not None:
            self.chat_client.disconnect_from_server()
            self.chat_client = None
        self.root_window.destroy()


def main() -> None:
    root_window = tk.Tk()
    SecureChatTkinterUI(root_window)
    root_window.mainloop()


if __name__ == "__main__":
    main()
