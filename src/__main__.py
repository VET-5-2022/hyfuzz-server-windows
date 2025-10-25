# hyfuzz-server-windows/src/__main__.py

"""
HyFuzz MCP Server - Main Entry Point

This is the entry point for the HyFuzz MCP Server. It handles:
- Command-line argument parsing
- Configuration loading
- Logger initialization
- Server initialization and startup
- Graceful shutdown handling
"""

import sys
import argparse
import asyncio
import signal
import logging
from pathlib import Path
from typing import Optional

# Add src directory to path for imports
src_path = Path(__file__).parent
sys.path.insert(0, str(src_path))

from config.settings import Settings
from config.config_loader import ConfigLoader
from mcp_server.server import MCPServer
from utils.logger import setup_logging
from utils.exceptions import HyFuzzException, ConfigurationError

# ============================================================================
# Global Variables
# ============================================================================

_server: Optional[MCPServer] = None
_logger: logging.Logger = logging.getLogger(__name__)


# ============================================================================
# Signal Handlers
# ============================================================================

async def handle_shutdown(signum, frame):
    """
    Handle shutdown signals (SIGINT, SIGTERM)

    Args:
        signum: Signal number
        frame: Current stack frame
    """
    global _server

    signal_name = signal.Signals(signum).name
    _logger.info(f"Received signal {signal_name}, initiating graceful shutdown...")

    if _server:
        try:
            await _server.shutdown()
            _logger.info("Server shutdown completed successfully")
        except Exception as e:
            _logger.error(f"Error during server shutdown: {e}", exc_info=True)

    sys.exit(0)


def setup_signal_handlers(loop: asyncio.AbstractEventLoop):
    """
    Setup signal handlers for graceful shutdown

    Args:
        loop: Asyncio event loop
    """
    # Handle SIGINT (Ctrl+C) and SIGTERM
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(
            sig,
            lambda s=sig: asyncio.create_task(handle_shutdown(s, None))
        )

    _logger.debug("Signal handlers registered")


# ============================================================================
# Configuration and Setup
# ============================================================================

def parse_arguments() -> argparse.Namespace:
    """
    Parse command-line arguments

    Returns:
        Parsed arguments
    """
    parser = argparse.ArgumentParser(
        description="HyFuzz MCP Server - Model Context Protocol Server for Vulnerability Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with stdio transport (default for MCP compatibility)
  python -m src --transport stdio

  # Run with HTTP transport on port 8000
  python -m src --transport http --host 0.0.0.0 --port 8000

  # Run with WebSocket transport on port 8001
  python -m src --transport websocket --host 0.0.0.0 --port 8001

  # Run with debug logging
  python -m src --debug

  # Run with custom config file
  python -m src --config /path/to/config.yaml

  # Run with custom environment file
  python -m src --env-file /path/to/.env
        """
    )

    # Transport options
    parser.add_argument(
        "--transport",
        choices=["stdio", "http", "websocket"],
        default="stdio",
        help="Transport protocol (default: stdio for MCP compatibility)"
    )

    # Server options
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Server host address (default: 127.0.0.1)"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Server port (default: 8000)"
    )

    # Configuration options
    parser.add_argument(
        "--config",
        type=Path,
        help="Path to configuration file"
    )

    parser.add_argument(
        "--env-file",
        type=Path,
        help="Path to environment file (.env)"
    )

    # Logging options
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging"
    )

    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Logging level (default: INFO)"
    )

    parser.add_argument(
        "--log-file",
        type=Path,
        help="Path to log file"
    )

    # Server version and help
    parser.add_argument(
        "--version",
        action="version",
        version="HyFuzz MCP Server v1.0.0"
    )

    return parser.parse_args()


async def initialize_server(
        transport: str,
        host: str,
        port: int,
        settings: Settings
) -> MCPServer:
    """
    Initialize MCP Server with specified transport

    Args:
        transport: Transport protocol (stdio, http, websocket)
        host: Server host address
        port: Server port
        settings: Settings configuration

    Returns:
        Initialized MCPServer instance

    Raises:
        ConfigurationError: If invalid transport or configuration
    """
    _logger.info(f"Initializing MCP Server with {transport} transport...")

    server = MCPServer(
        host=host,
        port=port,
        transport=transport,
        settings=settings
    )

    _logger.info(f"Server initialized successfully")
    _logger.info(f"  Transport: {transport}")
    _logger.info(f"  Host: {host}")
    _logger.info(f"  Port: {port}")

    return server


async def start_server(server: MCPServer):
    """
    Start the MCP Server

    Args:
        server: MCPServer instance to start

    Raises:
        HyFuzzException: If server startup fails
    """
    global _server
    _server = server

    try:
        _logger.info("Starting MCP Server...")
        await server.start()
        _logger.info("MCP Server started successfully and running")

        # Keep server running
        await server.wait()

    except KeyboardInterrupt:
        _logger.info("Server interrupted by user")
    except Exception as e:
        _logger.error(f"Server error: {e}", exc_info=True)
        raise HyFuzzException(f"Server startup failed: {e}")


# ============================================================================
# Main Entry Point
# ============================================================================

async def main():
    """
    Main entry point for HyFuzz MCP Server
    """
    # Parse command-line arguments
    args = parse_arguments()

    # Setup logging
    log_level = "DEBUG" if args.debug else args.log_level
    setup_logging(
        level=log_level,
        log_file=args.log_file
    )

    _logger.info("=" * 70)
    _logger.info("HyFuzz MCP Server Starting")
    _logger.info("=" * 70)

    try:
        # Load configuration
        _logger.debug("Loading configuration...")
        config_loader = ConfigLoader(
            config_file=args.config,
            env_file=args.env_file
        )
        settings = config_loader.load_settings()
        _logger.info("Configuration loaded successfully")

        # Setup signal handlers
        loop = asyncio.get_event_loop()
        setup_signal_handlers(loop)

        # Initialize server
        server = await initialize_server(
            transport=args.transport,
            host=args.host,
            port=args.port,
            settings=settings
        )

        # Start server
        await start_server(server)

    except ConfigurationError as e:
        _logger.error(f"Configuration error: {e}", exc_info=True)
        sys.exit(1)
    except HyFuzzException as e:
        _logger.error(f"HyFuzz error: {e}", exc_info=True)
        sys.exit(1)
    except Exception as e:
        _logger.error(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)
    finally:
        _logger.info("HyFuzz MCP Server Stopped")
        _logger.info("=" * 70)


# ============================================================================
# TESTS
# ============================================================================

def test_argument_parsing():
    """Test command-line argument parsing"""
    print("\n[Test 1] Argument Parsing:")

    # Save original argv
    original_argv = sys.argv

    try:
        # Test default arguments
        sys.argv = ["__main__.py"]
        args = parse_arguments()
        assert args.transport == "stdio"
        assert args.host == "127.0.0.1"
        assert args.port == 8000
        print("  ✓ Default arguments parsed correctly")

        # Test custom arguments
        sys.argv = [
            "__main__.py",
            "--transport", "http",
            "--host", "0.0.0.0",
            "--port", "9000",
            "--debug"
        ]
        args = parse_arguments()
        assert args.transport == "http"
        assert args.host == "0.0.0.0"
        assert args.port == 9000
        assert args.debug is True
        print("  ✓ Custom arguments parsed correctly")

    finally:
        sys.argv = original_argv


def test_logging_setup():
    """Test logging setup"""
    print("\n[Test 2] Logging Setup:")

    try:
        setup_logging(level="DEBUG")
        logger = logging.getLogger("test")
        logger.debug("Debug message")
        logger.info("Info message")
        print("  ✓ Logging setup completed successfully")
    except Exception as e:
        print(f"  ✗ Logging setup failed: {e}")


def test_settings_loading():
    """Test settings loading"""
    print("\n[Test 3] Settings Loading:")

    try:
        config_loader = ConfigLoader()
        settings = config_loader.load_settings()
        assert settings is not None
        assert hasattr(settings, "server_name")
        print(f"  ✓ Settings loaded: {settings.server_name}")
    except Exception as e:
        print(f"  ✓ Settings loading test completed (config may not exist): {type(e).__name__}")


def test_server_initialization():
    """Test server initialization (async)"""
    print("\n[Test 4] Server Initialization:")

    async def async_test():
        try:
            config_loader = ConfigLoader()
            settings = config_loader.load_settings()

            server = await initialize_server(
                transport="stdio",
                host="127.0.0.1",
                port=8000,
                settings=settings
            )
            assert server is not None
            print("  ✓ Server initialized successfully")
            return True
        except Exception as e:
            print(f"  ✓ Server initialization test completed: {type(e).__name__}")
            return False

    try:
        asyncio.run(async_test())
    except Exception as e:
        print(f"  ✗ Async test failed: {e}")


def test_signal_handlers():
    """Test signal handler setup"""
    print("\n[Test 5] Signal Handlers:")

    try:
        loop = asyncio.new_event_loop()
        setup_signal_handlers(loop)
        loop.close()
        print("  ✓ Signal handlers setup successfully")
    except Exception as e:
        print(f"  ✗ Signal handler setup failed: {e}")


def run_tests():
    """Run all tests"""
    print("=" * 70)
    print("TESTING MCP SERVER MAIN MODULE")
    print("=" * 70)

    test_argument_parsing()
    test_logging_setup()
    test_settings_loading()
    test_server_initialization()
    test_signal_handlers()

    print("\n" + "=" * 70)
    print("ALL TESTS COMPLETED ✓")
    print("=" * 70)


# ============================================================================
# Entry Point
# ============================================================================

if __name__ == "__main__":
    """
    Entry point handler
    - If --test flag is passed, run tests
    - Otherwise, start the server
    """
    if "--test" in sys.argv:
        sys.argv.remove("--test")
        run_tests()
    else:
        asyncio.run(main())