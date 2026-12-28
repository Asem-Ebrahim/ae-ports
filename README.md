# AE Ports

See which ports are open on your servers and which ones should be closed. Written in Go with the standard library only.

## Install

You need Go 1.21 or newer.

```
go install github.com/Asem-Ebrahim/ae-ports@latest
```

## Use it

```
ae-ports
ae-ports example.com
ae-ports example.com --allow 22,80,443
```

- **No host:** checks this computer and shows which ports other devices on your network may reach
- **A host:** checks a server the way a stranger on the internet would see it
- **`--allow`:** reports every open port that is not on your list

## Notice changes

```
ae-ports example.com --save web.json
ae-ports example.com --compare web.json
```

The second command shows which ports opened or closed since the first. Run it on a schedule to catch a port that somebody opened by accident.

## What the labels mean

| Label | Meaning |
| :-- | :-- |
| OK | Meant to be reachable |
| CHECK | Often left open by accident |
| CLOSE | Should not be reachable, such as a database or a remote desktop |

The same port can get a different label in a different place. A database open to the internet is marked CLOSE. A database that only your own computer can reach is marked OK.

## Exit codes

| Code | Meaning |
| :-- | :-- |
| 0 | Nothing needs closing |
| 1 | A port should be closed, or a new one opened since the saved result |
| 2 | The check could not run |

## What it does on the network

It opens an ordinary connection to each port and closes it again. Services that greet visitors are read once. Quiet ones get a single HTTP request, which can be turned off with `--no-banner`. It does not guess passwords or send attacks, and it checks one host at a time.

By default it checks 64 common ports. Use `--ports 1-1024` or `--all` for more. A firewall can hide a port, so an empty result does not prove that nothing is running.

## Permission

Check servers you own or have permission to test. Some hosting providers have their own rules about port scans.

## Run the tests

```
go test ./...
```
