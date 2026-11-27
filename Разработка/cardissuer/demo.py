"""Модель собственной карты для демо и тестов. Без доступа к COM или клиенту Iceman."""
from __future__ import annotations

from dataclasses import dataclass, field

from .model import (
    AuthFailure, Card, ConnectionFailure, FACTORY_ACL, IssuerError, Settings, ZERO, acl_conditions,
)
from .reader import KeyType

DATA_READ = ("AB", "AB", "AB", "B", "AB", "B", "AB", "")
DATA_WRITE = ("AB", "", "", "B", "B", "", "B", "")
TRAILER_READ_ACCESS = ("A", "A", "A", "AB", "AB", "AB", "AB", "AB")


@dataclass
class DemoCard:
    identity: Card
    blocks: list[str] = field(repr=False)


class DemoReader:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.card: DemoCard | None = None
        self.connected = False
        self.counter = 0
        self.put_card()

    def connect(self) -> str:
        self.connected = True
        return "Симулятор · виртуальный считыватель"

    def put_card(self, profile: str = "blank") -> Card:
        self.counter += 1
        if profile not in {"blank", "used", "partial", "unsupported"}:
            raise IssuerError("Неизвестный сценарий демо.")
        if self.card is not None and self.counter > 1:
            self.counter -= 1
            raise IssuerError("Сначала снимите текущую демо-карту.")
        uid = f"{0x04000000 + self.counter:08X}"
        identity = Card(uid, "0004", "00" if profile == "unsupported" else "08")
        blocks = [ZERO] * 64
        blocks[0] = uid + "00" * 12
        base_trailer = self.settings.factory_a + FACTORY_ACL + "69" + self.settings.factory_b
        for sector in range(16):
            blocks[sector * 4 + 3] = base_trailer
        if profile == "used":
            blocks[1] = "11" * 16
            blocks[42] = "22" * 16
        elif profile == "partial":
            for sector in range(5):
                blocks[sector * 4 + 3] = self.settings.trailer(self.settings.edit_acl)
            for block, data in self.settings.sector1_blocks.items():
                blocks[block] = data
            blocks[42] = "33" * 16
        self.card = DemoCard(identity, blocks)
        return identity

    def remove_card(self) -> None:
        self.card = None

    def reinsert(self, card: DemoCard) -> None:
        if self.card is not None:
            raise IssuerError("Сначала снимите текущую демо-карту.")
        self.card = card

    def identify(self) -> Card | None:
        if not self.connected:
            raise ConnectionFailure("Симулятор отключён.")
        return self.card.identity if self.card else None

    def _auth(self, sector: int, kind: KeyType, key: str) -> tuple[list[str], int, tuple[int, ...]]:
        if self.identify() is None or self.card is None:
            raise IssuerError("На виртуальном считывателе нет карты.")
        blocks = self.card.blocks
        start = sector * 4
        trailer = blocks[start + 3]
        conditions = acl_conditions(trailer[12:18])
        if kind == "A" and key != trailer[:12]:
            raise AuthFailure("Демо: Key A отклонён.")
        if kind == "B" and (key != trailer[20:32] or conditions[3] in (0, 1, 2)):
            raise AuthFailure("Демо: Key B отклонён.")
        return blocks, start, conditions

    def read_sector(self, sector: int, kind: KeyType, key: str) -> dict[int, str]:
        blocks, start, conditions = self._auth(sector, kind, key)
        if any(kind not in DATA_READ[c] for c in conditions[:3]) or kind not in TRAILER_READ_ACCESS[conditions[3]]:
            raise AuthFailure("Демо: ACL запретил чтение сектора.")
        trailer = blocks[start + 3]
        visible_b = trailer[20:32] if conditions[3] in (0, 1, 2) else "00" * 6
        return {start: blocks[start], start + 1: blocks[start + 1], start + 2: blocks[start + 2],
                start + 3: "00" * 6 + trailer[12:20] + visible_b}

    def write_block(self, block: int, kind: KeyType, key: str, data: str,
                    *, permanent: bool = False) -> None:
        if block not in range(1, 64):
            raise IssuerError("Демо: заводской блок 0 защищён.")
        blocks, _, conditions = self._auth(block // 4, kind, key)
        offset = block % 4
        if offset == 3:
            if (conditions[3], kind) not in {(1, "A"), (3, "B")}:
                raise IssuerError("Демо: ACL запретил запись трейлера.")
            final_conditions = acl_conditions(data[12:18])
            if final_conditions[3] in (6, 7) and not permanent:
                raise IssuerError("Демо: требуется подтверждение необратимой блокировки.")
        elif kind not in DATA_WRITE[conditions[offset]]:
            raise IssuerError("Демо: ACL запретил запись данных.")
        blocks[block] = data
