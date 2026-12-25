"""Agent Studio: the catalog. Agents a person can start from, as they were shipped with this Desk.

Nothing is fetched. The catalog is two things that are both inside the Desk's own files, shown alike:

- the five templates the Studio was built with (``templates.py``), written in the four languages of the interface
  and each tried on the synthetic books;
- the files of the folder ``catalog/`` beside this module: one agent's file each (``portable.py``), with the two
  parts a file in a catalog has beside its configuration: ``about`` (its id, its version, its category, who
  published it) and ``translations`` (its words in other languages).

A file of the folder is somebody's contribution and is read as any file from outside is. It grants nothing: when
one is opened as a draft, what arrives ticked is decided by ``portable.draft`` for the person who opens it, from
what only reads the workspace's own data or calculates. A file the Desk cannot read is not listed and is named in
``refused``, so that a build that carries one is found by a test and not by a person.

A catalog entry's ``signature`` is ``"verified"`` only when the file carries a valid signature from a public key
trusted by the Desk administrator for ``about.publisher``; otherwise it is ``"none"``, ``"untrusted"``, or
``"invalid"``.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..config import VERSION
from ..errors import AppError, NotFound
from . import portable, templates
from .abilities import LANGUAGES, ability_tools, kind, language, title

if TYPE_CHECKING:
    from ..app import Engine

log = logging.getLogger("desk.studio.catalog")

DIR = Path(__file__).resolve().parent / "catalog"
PUBLISHER = "OfinTech"                 # who wrote the five templates the Desk was built with
BUILT_IN, FILE = "built_in", "file"   # where an entry is from
UNSIGNED = portable.UNSIGNED

# The category of each of the five built-in templates. A file says its own, in ``about``.
BUILT_IN_CATEGORY = {"accounts_receivable": "accounts_receivable", "duplicate_payments": "accounts_payable",
                     "cash_flow": "treasury", "expense_review": "expense_management", "month_end_close": "month_end_closing"}


@lru_cache(maxsize=4)
def _read(folder: Path) -> tuple[tuple[tuple[str, dict[str, Any]], ...], tuple[tuple[str, str], ...]]:
    """The files of a folder that are catalog entries, by id, and the files that were refused with why. Read once:
    the folder is part of the build."""
    found: dict[str, dict[str, Any]] = {}
    refused: list[tuple[str, str]] = []
    for path in sorted(folder.glob("*" + portable.SUFFIX)) if folder.is_dir() else []:
        try:
            if path.stat().st_size > portable.FILE_CHARS * 4:
                raise AppError("too large", code="agent_file_large")
            document = json.loads(path.read_text(encoding="utf-8"))
            about = portable.described(document)
            if about is None:
                raise AppError("no about", code="catalog_no_about")
            # a file is found by its id, so the id is its name: no two files share one, and none has the id of a
            # template the Desk was built with, whose ids all hold an underscore and a file's cannot
            if path.name != about["id"] + portable.SUFFIX:
                raise AppError("its name is not its id", code="catalog_name")
            portable.checked(document)              # in every language it is written in
            found[about["id"]] = document
        except AppError as exc:
            refused.append((path.name, exc.code))
        except (OSError, ValueError, RecursionError):
            refused.append((path.name, "agent_file_not_one"))
    for name, why in refused:
        log.warning("catalog: %s is not listed (%s)", name, why)
    return tuple(found.items()), tuple(refused)


def refused(folder: Path = DIR) -> list[tuple[str, str]]:
    """The files of the folder that are not listed, each with the code of why."""
    return list(_read(folder)[1])


def _abilities(engine: Engine, names: list[str] | tuple[str, ...], lang: str) -> tuple[list[dict[str, str]], list[str]]:
    """The abilities an entry names that this Desk has, each with its title and what kind of thing it does, and the
    names it has no ability for."""
    tools = ability_tools(engine)
    return ([{"id": name, "title": title(name, lang), "kind": kind(tools[name])} for name in names if name in tools],
            [name for name in names if name not in tools])


def _built_in(engine: Engine, template: dict[str, Any], lang: str) -> dict[str, Any]:
    fields = templates.fields(template, lang)
    abilities, unknown = _abilities(engine, template["abilities"] + template["when_there"], lang)
    asks_first, _ = _abilities(engine, template["asks_first"], lang)
    return {"id": template["id"], "source": BUILT_IN, "category": BUILT_IN_CATEGORY[template["id"]], "publisher": PUBLISHER,
            "version": VERSION, "languages": list(LANGUAGES), "language": lang, "signature": UNSIGNED,
            "name": fields["name"], "description": fields["description"], "responsibilities": fields["responsibilities"],
            "instructions": fields["instructions"], "abilities": abilities, "asks_first": asks_first, "unknown": unknown,
            "knowledge": [], "schedule": fields["schedule"]}


def _from_file(engine: Engine, document: dict[str, Any], lang: str) -> dict[str, Any]:
    about = portable.described(document) or {}
    written = portable.languages(document)
    shown = lang if lang in written else written[0]
    config, _ = portable.checked(document, shown)
    abilities, unknown = _abilities(engine, config.abilities, lang)
    stored = config.stored()
    sig_status = portable.verify_signature(document, engine.settings.studio_trusted_publishers)
    return {"id": about["id"], "source": FILE, "category": about["category"], "publisher": about["publisher"],
            "version": about["version"], "languages": written, "language": shown, "signature": sig_status,
            "name": config.name, "description": config.description, "responsibilities": config.responsibilities,
            "instructions": config.instructions, "abilities": abilities, "asks_first": [], "unknown": unknown,
            "knowledge": list(config.knowledge), "schedule": stored["schedule"]}


def listing(engine: Engine, lang: str | None, folder: Path = DIR) -> dict[str, Any]:
    """Everything a person can start from, in their language where an entry has it: what each is for, what it would
    read, who published it and in which version. Reading it writes nothing."""
    lang = language(lang)
    entries = [_built_in(engine, template, lang) for template in templates.TEMPLATES]
    entries += [_from_file(engine, document, lang) for _, document in _read(folder)[0]]
    return {"categories": list(portable.CATEGORIES), "entries": entries}


def draft(engine: Engine, workspace: dict[str, Any], user_id: str, entry_id: str, lang: str | None,
          folder: Path = DIR) -> dict[str, Any]:
    """One entry as a draft for this person in this workspace, with what it leaves for them to decide. Saves nothing.

    A built-in template is opened as it always was. A file is opened as any file from outside is: what arrives
    ticked is decided here and not by the file."""
    lang = language(lang)
    if entry_id in templates.IDS:
        out = templates.draft(engine, workspace, user_id, entry_id, lang)
        return out | {"catalog": {"id": entry_id, "source": BUILT_IN, "publisher": PUBLISHER, "version": VERSION,
                                  "signature": UNSIGNED}}
    document = dict(_read(folder)[0]).get(entry_id)
    if document is None:
        raise NotFound("There is no such entry in the catalog.")
    about = portable.described(document) or {}
    out = portable.draft(engine, workspace, user_id, document, lang)
    return out | {"catalog": {"id": entry_id, "source": FILE, "publisher": about["publisher"], "version": about["version"],
                              "signature": out["signature"]}}
