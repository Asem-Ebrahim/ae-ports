# AE Ports

Shows you which ports are open on your server and which ones you should probably close. I wrote it in Go with nothing but the standard library.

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

The second command shows what opened or closed since the first. Put it on a schedule and you'll catch the port somebody opened by accident.

## What the labels mean

| Label | Meaning |
| :-- | :-- |
| OK | Meant to be reachable |
| CHECK | Often left open by accident |
| CLOSE | Should not be reachable, such as a database or a remote desktop |

The same port can get a different label depending on where it is. A database open to the internet gets CLOSE. If only your own computer can reach it, it's OK.

## Exit codes

| Code | Meaning |
| :-- | :-- |
| 0 | Nothing needs closing |
| 1 | A port should be closed, or a new one opened since the saved result |
| 2 | The check could not run |

## What it does on the network

It opens a normal connection to each port and closes it again. If the service says hello, it reads that once. If it stays quiet, it gets a single HTTP request, and you can turn that off with `--no-banner`. It doesn't guess passwords or send attacks, and it does one host at a time.

By default it checks 64 common ports. Use `--ports 1-1024` or `--all` for more. A firewall can hide a port, so an empty result doesn't prove nothing is running.

## Permission

Only check servers you own or have permission to test. Some hosting providers also have their own rules about port scans.

## Run the tests

```
go test ./...
```
