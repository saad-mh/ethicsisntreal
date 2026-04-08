# Secure Client-Server Chat Using Socket Programming (Python)

This project implements a secure multi-client chat system aligned with the project workflow in plan.md:

1. Server initialization (socket bind/listen)
2. Client connection and handshake
3. Username/password authentication
4. Secure message exchange over TLS
5. Message integrity verification via SHA-256
6. Message routing through a centralized server
7. Graceful client disconnection

## Project Structure

```text
secure-chat/
├── server.py
├── client.py
├── crypto_utils.py
├── message_protocol.py
├── auth_utils.py
├── registry.py
├── tkinter_client.py
├── users.json
├── tests/
│   ├── test_crypto.py
│   ├── test_protocol.py
│   └── test_registry.py
└── README.md
```

## Security Model

- Transport security: TLS using Python ssl module
- Integrity verification: SHA-256 hash on canonical chat payload
- Authentication: username/password from local users.json
- Concurrency: one server thread per client with lock-protected client registry

## Protocol Summary

All protocol messages are JSON objects delimited by newline characters.

Core message types:
- HANDSHAKE
- AUTH
- AUTH_RESPONSE
- CHAT
- USER_LIST_REQUEST
- USER_LIST
- ERROR
- EXIT

## Setup

### 1) Create TLS Certificate and Key

For local development, generate a self-signed certificate:

```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes
```

Place cert.pem and key.pem in the project root.

### 2) Verify Credentials File

users.json already includes demo users:
- alice / 1234
- bob / abcd
- saad / securepass

## Run

### Start Server

```bash
python server.py --host 127.0.0.1 --port 5000 --users-file users.json --cert-file cert.pem --key-file key.pem
```

### Start Client

Verified TLS mode (recommended for local cert trust):

```bash
python client.py --host 127.0.0.1 --port 5000 --username alice --password 1234 --ca-cert cert.pem
```

Insecure localhost mode (assignment demo only):

```bash
python client.py --host 127.0.0.1 --port 5000 --username bob --password abcd --insecure
```

### Start Tkinter Client UI

Launch the GUI client:

```bash
python tkinter_client.py
```

The UI provides these fields and actions:
- Server IP
- Port
- Username
- Password
- Recipient
- Connect and Disconnect controls
- Scrollable chat display
- Message input and Send button

Broadcast behavior:
- Enter `@a` in the Recipient field to send a broadcast message.
- The server fans out that message to all connected clients except the sender.

TLS notes for the GUI mode:
- `cert.pem` is used by the client to verify the server certificate.
- `key.pem` remains required for the server startup and is validated by the UI as part of the project setup expectation.

## Client Commands

- /send <recipient> <message>
- /list
- /help
- /exit

Broadcast from CLI:
- Use `/send @a <message>` to broadcast to all connected clients except yourself.

Raw text after a /send command is sent to the last recipient.

## Tests

Run all unit tests:

```bash
python -m unittest discover -s tests -p "test_*.py"
```

## Design Notes

- Responsibilities are split into focused modules to keep control flow readable.
- Complex logic such as stream framing, routing, and hash verification is broken into small helper methods.
- Error payloads are explicit and user-facing so failures are easy to debug in an academic demonstration.
