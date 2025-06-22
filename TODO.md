# TODO

## DONE Key exchange
During the initial handshake a key exchange should occur that can later be used for symmetric encryption.
This key exchange should be using the KEM (Key Encapsulation) and with a quantum
safe encryption scheme, likely module lattice(aka kyber).

## DONE Symmetric encryption
After the handshake the actual encrypted connection can begin, symmetrically encrypted with the key from the key exchange.
This will be encrypted by some block cipher, as far as I know most existing block cipher
are quantum safe so we can just use something like AES.

## Client Authentication
We will add public/private key based authentication.
For this the client should be able te generate a keypair (similar to ssh-keygen),
this should of course use a quantum safe scheme.
For the server we should be able to store a config file with a list of trusted
public keys.
The server should then be able to authenticate a user with the list keys, likely
with some sort of challenge based on the public keys.

## Server Authentication
The client should also be able to authenticate the server.
This should once again work with public/private key encryption scheme, similar to the client authentication.
The client should be notified if the fingerprint of the server has changed.

## Better handling of the terminal
Currently we only send stdin and stdout over the connection.
This means the terminal is currently quite basic to use, programs such a vim are
not supported because they require additional signal to be send about the screen
size, and no colors are supported.

Some protocols we should add support for:
- Signals (I think this is also how terminal size is communicated)
- True color support
- Programs should detect that it is tty/interactive session
- https://developerlife.com/2024/08/20/tty-linux-async-rust/

## Graceful error handling
The code base is currently littered with expects and unwraps, more function should
return Result/Option for better error handling.

## Multithreaded server
The server should be multithreaded, this way multiple clients can connect.

## Data integrity
For error correction and detection it would probably be wise if for all packets
there was some sort of checksum for detecting errors.

## Nice stuff
- Able to specify custom key paths
- Add timeouts to stuff zo we don't wait indefinitely for key exchange for example
