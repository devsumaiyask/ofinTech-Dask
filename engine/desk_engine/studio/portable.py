"""Agent Studio: an agent as a file, to take out of one Desk and bring into another.

The file is data and nothing else: one JSON document that names its format and the version of that format, and
holds the part of an agent's configuration that means the same thing in any Desk. Nothing in it is run, here or
anywhere. It has no step, no query, no address and no script, and a file that holds a field this module does not
know is refused as a whole, never read in part.

What a file carries: the agent's name, what it is for, its responsibilities and its rules (a person's words, checked
when the file is read as a person's own words are); the abilities it names, by the name the Desk's registry gives
them; the built-in skills it follows, by name; its timetable; and what it says about being told from memory.

What a file never carries:

- anything the server controls: the agent's id, its workspace, its owner, its versions and their notes, its state,
  its runs, its tests and its approvals. They are not in a configuration at all (``config.py``), so a file has
  nowhere to hold them;
- a team's plan, which names agents of its own workspace by their ids;
- rules approved from a policy: each rests on a document of the workspace it was approved in, and quotes it;
- the names of skills the workspace wrote or imported itself;
- the clock a timetable keeps, where the agent named one: a file's timetable is read on the clock of the
  workspace it is brought into;
- who is told the result, where, and whether a person reads it first.

A file in a catalog (``catalog.py``) holds two more parts, and any file may: ``about`` (an id, a version, one of
ten categories, who published it, and the language its words are written in) and ``translations`` (its name, what
it is for, its responsibilities and its rules in other languages of the interface). Both are words and names and
are checked as such. Neither is written when an agent is taken out: an agent of a workspace is not a catalog's
entry. A file may also carry a ``signature`` over its canonical contents; the Desk says ``"Signed by {publisher}"``
only when the signature verifies against a public key trusted by the Desk administrator.

Reading a file gives a draft in the shape of a draft proposed from a sentence (``propose.py``), so the builder opens
it like one. Nothing is saved and nothing is switched on. What the draft may do is decided here, for this person in
this workspace, and never by the file:

- an ability that only reads the workspace's own data or calculates, and that this person can use here, arrives
  ticked;
- one that creates, changes, sends or reaches outside is never ticked: it is named, for the person to tick;
- one this person cannot use here is named and left out, and so is a name this Desk has no ability for;
- a skill is kept only where it is switched on in this workspace;
- the result goes to the person who brought the file in, and to nobody else.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import json
import re
from typing import TYPE_CHECKING, Annotated, Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..errors import Invalid
from ..skills.loader import builtin_skills, enabled_index
from .abilities import LANGUAGES, ability_tools, kind
from .config import SCHEMA_VERSION, AgentConfig, MemoryUse, Output, Timetable, unseen, words
from .propose import ABILITIES, HOW, JOB, TICKED_KINDS, WHEN

if TYPE_CHECKING:
    from ..app import Engine

FORMAT = "ofintech-desk-agent"
FORMAT_VERSION = 1
SUFFIX = ".agent.json"
FILE_CHARS = 200_000                 # what a file may be at most, written as JSON
NAME_PART = 60                       # how much of an agent's name its file is called by
NAMES_SHOWN = 20

UNSIGNED = "none"
SIGNED_VERIFIED = "verified"
SIGNED_UNTRUSTED = "untrusted"
SIGNED_INVALID = "invalid"
SIGNATURE_STATUSES = (UNSIGNED, SIGNED_VERIFIED, SIGNED_UNTRUSTED, SIGNED_INVALID)

# What a file holds, and nothing else. A field that is not named here is refused, with the whole file.
TOP = ("format", "format_version", "config", "about", "translations", "signature")
WORDS = ("name", "description", "responsibilities", "instructions")      # what a translation holds, and nothing else
PUBLISHER_CHARS = 80
# What a catalog sorts its entries by (``catalog.py``). The interface has a name for each in its four languages.
CATEGORIES = ("accounting", "accounts_payable", "accounts_receivable", "treasury", "reconciliation", "financial_planning",
              "financial_reporting", "expense_management", "month_end_closing", "industry_specific")
CARRIED = ("schema_version", "name", "description", "responsibilities", "instructions", "abilities", "knowledge",
           "schedule", "memory")
TIMETABLE = ("type", "cron", "missed")

# Every part of an agent a file can be said to have left behind, every question a draft from a file can ask beyond
# what any draft asks (``propose.QUESTION_CODES``), and every reason a file is refused. The interface has a
# sentence for each in its four languages (ui/src/lib/studio.ts).
LEFT_OUT = ("delivery", "own_skills", "policy_rules", "timezone")
QUESTION_CODES = ("file_abilities_unknown", "file_knowledge_not_here", "file_hidden_removed")
REFUSALS = ("agent_file_not_one", "agent_file_newer", "agent_file_large", "agent_file_fields", "agent_file_team",
            "agent_file_invalid")

_NOT_A_NAME = re.compile(r"[^A-Za-z0-9_.]")


class About(BaseModel):
    """What a file says of itself where it is one of many: an id that is its file's name, a version, a category, who
    published it, and the language its configuration's words are written in. All of it is the file's own word."""
    model_config = ConfigDict(extra="forbid")
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")]
    version: Annotated[str, Field(pattern=r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")]
    category: Literal["accounting", "accounts_payable", "accounts_receivable", "treasury", "reconciliation",
                      "financial_planning", "financial_reporting", "expense_management", "month_end_closing",
                      "industry_specific"]
    publisher: str = Field(min_length=1, max_length=PUBLISHER_CHARS)
    language: Literal["en", "ar", "es", "fr"] = "en"

    @field_validator("publisher", mode="before")
    @classmethod
    def _one_line(cls, value: Any) -> Any:
        return words(value)


# -- taking an agent out ----------------------------------------------------------------------------------------------
def as_file(config: AgentConfig) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """An agent's configuration as a file, and what of it the file does not carry."""
    if config.team is not None:
        raise Invalid("A team is not taken out as a file: its plan names agents of this workspace. Take out each of "
                      "its agents.", code="agent_file_team")
    stored = config.stored()
    left: list[dict[str, Any]] = []
    carried: dict[str, Any] = {key: stored[key] for key in ("schema_version", "name", "description", "responsibilities",
                                                            "instructions", "abilities")}
    built_in = builtin_skills()
    carried["knowledge"] = [name for name in config.knowledge if name in built_in]
    if len(carried["knowledge"]) < len(config.knowledge):
        left.append({"code": "own_skills", "count": len(config.knowledge) - len(carried["knowledge"])})
    if config.policy_rules:
        left.append({"code": "policy_rules", "count": len(config.policy_rules)})
    if isinstance(config.schedule, Timetable):
        carried["schedule"] = {"type": "schedule", "cron": config.schedule.cron, "missed": config.schedule.missed}
        if config.schedule.timezone:
            left.append({"code": "timezone"})
    else:
        carried["schedule"] = {"type": "manual"}
    if config.memory != MemoryUse():
        carried["memory"] = config.memory.model_dump(mode="json")
    if config.output != Output() or config.review.before_delivery:
        left.append({"code": "delivery"})
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "config": carried}, left


def file_name(name: str) -> str:
    """What an agent's file is called: the letters and digits of its name, in any script, and the format's ending."""
    kept = "".join(ch if ch.isalnum() else " " for ch in name)
    return ("-".join(kept.split())[:NAME_PART].rstrip("-") or "agent") + SUFFIX


def canonical_bytes(document: Any) -> bytes:
    """Canonical UTF-8 JSON bytes of a file's signed payload (everything except ``signature``)."""
    payload = {key: value for key, value in document.items() if key != "signature"} if isinstance(document, dict) else document
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(document: Any) -> str:
    """A file's fingerprint, as the audit record keeps it: of what it says, whatever order its fields are written in."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def _load_ed25519_public_key(raw: str) -> Ed25519PublicKey:
    text = raw.strip()
    if text.startswith("-----BEGIN "):
        loaded = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("not an Ed25519 public key")
        return loaded
    padded = text + "=" * (-len(text) % 4)
    key_bytes = base64.urlsafe_b64decode(padded)
    return Ed25519PublicKey.from_public_bytes(key_bytes)


def verify_signature(document: Any, trusted_publishers: Mapping[str, str] | None = None) -> str:
    """Check a file's ``signature`` against the Desk's trusted publishers.
