"""Optional project settings in ``.mcpfence.toml``."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAME = ".mcpfence.toml"
KNOWN_KEYS = {"ignore", "exclude", "fail-on", "min-severity"}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    ignore: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    fail_on: str | None = None
    min_severity: str | None = None
    path: Path | None = None


def find_config(paths: list[Path]) -> Path | None:
    candidates = [p if p.is_dir() else p.parent for p in paths] + [Path.cwd()]
    for directory in candidates:
        candidate = directory / CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    unknown = set(data) - KNOWN_KEYS
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(sorted(unknown))}")
    for key in ("ignore", "exclude"):
        if key in data and not (
            isinstance(data[key], list) and all(isinstance(v, str) for v in data[key])
        ):
            raise ConfigError(f"{path}: '{key}' must be a list of strings")
    return Config(
        ignore=list(data.get("ignore", [])),
        exclude=list(data.get("exclude", [])),
        fail_on=data.get("fail-on"),
        min_severity=data.get("min-severity"),
        path=path,
    )
