import traceback


def log_exception_without_message(logger, message, exc):
    """
    Log an exception's type and stack frames, but not its message,
    which may echo lockfile values.
    """

    frames = "".join(
        traceback.format_tb(exc.__traceback__)
    )

    logger.error(
        "%s: %s\nTraceback (most recent call last):\n%s",
        message,
        type(exc).__name__,
        frames.rstrip(),
        # Keeps its newlines past backend.security.ControlCharacterFilter.
        extra={"supplyguard_multiline": True},
    )
