"""Progressive asynchronous tarpit for slowing down captured Mirror sessions."""

from __future__ import annotations

import asyncio

from app.config import Settings


def compute_tarpit_delay(action_number: int, settings: Settings) -> float:
    """Calculate progressive delay (in seconds) for a Mirror session request.

    Args:
        action_number: 1-based action counter for the current Mirror session.
        settings: Application settings controlling tarpit curve and upper bound.

    Returns:
        Delay in seconds bounded by ``settings.tarpit_max_delay_seconds``,
        or ``0.0`` if tarpit is disabled.
    """
    if not settings.tarpit_enabled:
        return 0.0

    base = max(0.0, settings.tarpit_base_delay_seconds)
    step = max(0.0, settings.tarpit_step_seconds)
    cap = max(0.0, settings.tarpit_max_delay_seconds)

    effective_steps = max(0, action_number - 1)
    delay = min(cap, base + effective_steps * step)
    return round(delay, 4)


async def apply_tarpit(action_number: int, settings: Settings) -> float:
    """Sleep asynchronously according to the progressive tarpit curve."""
    delay = compute_tarpit_delay(action_number=action_number, settings=settings)
    if delay > 0:
        await asyncio.sleep(delay)
    return delay
