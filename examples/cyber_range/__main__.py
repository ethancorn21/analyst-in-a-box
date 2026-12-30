import argparse
import sys

from .server import RangeServer


def main(arguments=None):
    parser = argparse.ArgumentParser(prog="python3 -m examples.cyber_range", description="Run the simulated Meridian Dynamics enterprise on this machine.")
    parser.add_argument("--host", default="127.0.0.1", help="a loopback address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8899, help="default 8899; 0 picks a free port")
    parser.add_argument("--quiet", action="store_true", help="do not log requests")
    options = parser.parse_args(arguments)
    try:
        server = RangeServer(options.host, options.port, note=None if options.quiet else lambda message: print(message, file=sys.stderr, flush=True))
    except (OSError, OverflowError, ValueError) as error:
        print(f"cannot start: {error}", file=sys.stderr)
        return 1
    print(f"Meridian Dynamics range is live. Give your agent this address: {server.url}/api/discovery", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
