"""Fail-closed 16-sector SL1 issuance through the real Iceman reader."""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from .ledger import IssuanceRepository
from .model import AuthFailure, Cancelled, Card, ConnectionFailure, FACTORY_ACL, IssuerError, Settings, ZERO
from .production_store import CLEAN_MIFARE_1K, LEGACY_FUDAN_BATCH, MAGIC_GEN1A_TEST, VULNERABLE_CLASSIC_1K, OWNED_STOCK_REPREPARE, ProductionStore
from .reader import CardIdentity, MagicIdentity, ProxmarkReader, ReadDenied
from .rfid_adapters import MagicGen1aAdapter
from .timing import CardTiming


class AlreadyIssued(IssuerError):
    pass


class RecoveryRequired(IssuerError):
    pass


@dataclass(frozen=True)
class IssueResult:
    uid: str
    profile: str
    fingerprint: str
    hardware_limited: bool
    hardware_reason: str = ""
    sectors: tuple[IssueSectorProof, ...] = ()
    block0_data: str | None = None
    preserved_data_blocks: tuple[int, ...] = ()


@dataclass(frozen=True)
class IssuedCheck:
    ready: bool
    reason: str
    report: "DiagnosticReport"
    profile: str


@dataclass(frozen=True)
class IssueSectorProof:
    number: int
    key_a: str
    key_b: str
    acl: str
    gpb: str
    data_blocks: tuple[int, ...]
    denied_data_blocks: tuple[int, ...]
    factory_keys_rejected: bool


Progress = Callable[[int, str, str], None]


class ProductionIssuer:
    def __init__(self, reader: ProxmarkReader, settings: Settings, store: ProductionStore,
                 ledger: IssuanceRepository, progress: Progress | None = None,
                 stop: Callable[[], bool] | None = None, trial_uid: str | None = None):
        self.reader = reader
        self.settings = settings
        self.store = store
        self.ledger = ledger
        self.progress = progress or (lambda _sector, _phase, _message: None)
        self.stop = stop or (lambda: False)
        self.magic_adapter = MagicGen1aAdapter()
        self.trial_uid = trial_uid
        self._timing: CardTiming | None = None
        self._last_factory_image: dict[int, str] | None = None

    def _mark(self, stage: str) -> None:
        if self._timing is not None:
            self._timing.mark(stage)

    def _guard(self, card: Card) -> None:
        if self.stop():
            raise Cancelled("Операция остановлена.")
        if self.reader.identify() != card:
            raise IssuerError("Карта исчезла или сменилась. Выпуск остановлен.")

    @staticmethod
    def _image_difference(expected: dict[int, str], observed: dict[int, str]) -> str | None:
        """Describe changed blocks without putting trailer keys or data in logs/UI."""
        differences = []
        for block in sorted(set(expected) | set(observed)):
            before, after = expected.get(block), observed.get(block)
            if before == after:
                continue
            if before is None or after is None:
                state = "блок отсутствует в снимке"
            elif block % 4 == 3:
                state = "трейлер отличается"
            elif before == ZERO:
                state = "ожидался пустой блок; обнаружены другие данные"
            elif after == ZERO:
                state = "ожидались исходные данные; блок пуст"
            else:
                state = "данные отличаются от ожидаемых"
            differences.append(f"{block} ({state})")
        return ", ".join(differences) if differences else None

    def _identity(self, card: Card) -> CardIdentity:
        """Keep the established Classic/Fudan path; probe Gen1a only if needed."""
        try:
            identity = self.reader.inspect_identity(card)
        except ConnectionFailure:
            raise
        except IssuerError as original:
            magic = getattr(self.reader, "probe_magic_gen1a", lambda _card: None)(card)
            if magic is None:
                raise original
            return magic
        if identity.magic_unknown:
            magic = getattr(self.reader, "probe_magic_gen1a", lambda _card: None)(card)
            if magic is not None:
                return magic
        return identity

    @staticmethod
    def _check_magic_block0(card: Card, block0: str) -> str:
        if not block0.startswith(card.uid) or len(card.uid) != 8:
            raise IssuerError("Magic Gen1a: блок 0 не соответствует UID.")
        raw = bytes.fromhex(block0)
        if raw[4] != raw[0] ^ raw[1] ^ raw[2] ^ raw[3]:
            raise IssuerError("Magic Gen1a: контрольный байт UID в блоке 0 не совпадает.")
        return hashlib.sha256(raw).hexdigest()

    def _magic_image(self, card: Card, phase: str) -> dict[int, str]:
        image = {}
        if callable(getattr(self.reader, "read_magic_image", None)):
            def update(sector: int) -> None:
                if self.stop():
                    raise Cancelled("Операция остановлена.")
                self.progress(sector + 1, phase,
                              f"Magic Gen1a: прочитан исходный сектор {sector + 1}/16")
            image = self.reader.read_magic_image(card, progress=update)
        else:
            for sector in range(16):
                self.progress(sector, phase, f"Magic Gen1a: читаем исходный сектор {sector + 1}/16")
                self._guard(card)
                image.update(self.reader.read_magic_sector(card, sector))
        if set(image) != set(range(64)):
            raise IssuerError("Magic Gen1a: исходная память прочитана не полностью.")
        self._check_magic_block0(card, image[0])
        self._guard(card)
        return image

    def capture_magic_test_template(self, card: Card) -> str:
        """One read-only template for an owned batch, never per-UID enrollment."""
        self._guard(card)
        if self.store.snapshot().get("magic_test", {}).get("enabled"):
            raise IssuerError("Эталон тестовой партии Magic Gen1a уже сохранён.")
        if self.store.card_status(card.uid) is not None:
            raise IssuerError("Magic Gen1a: карта уже есть в истории выпуска.")
        if self.reader.probe_magic_gen1a(card) is None:
            raise IssuerError("Magic Gen1a не подтверждена двумя ответами Iceman.")
        image = self._magic_image(card, "PREFLIGHT")
        self.store.set_magic_test_template({n: value for n, value in image.items() if n != 0})
        return self._check_magic_block0(card, image[0])

    def _preflight_magic(self, card: Card, state: dict, *, phase: str) -> str:
        config = state.get("magic_test") or {}
        template = config.get("template")
        if not config.get("enabled") or not isinstance(template, dict) or len(template) != 63:
            raise IssuerError("Для собственной тестовой партии Magic Gen1a один раз сохраните эталон в обслуживании.")
        self._mark(f"{phase.lower()}_hardware_image")
        image = self._magic_image(card, phase)
        self._mark(f"{phase.lower()}_template_comparison")
        for block in range(1, 64):
            if image[block] != template.get(str(block)):
                raise IssuerError(f"Magic Gen1a: блок {block} не совпадает с защищённым эталоном; запись запрещена.")
        self._mark(f"{phase.lower()}_source_key_auth")
        batch_auth = getattr(self.reader, "read_source_trailers", None)
        source_keys = tuple((image[sector * 4 + 3][:12], image[sector * 4 + 3][20:32])
                            for sector in range(16))
        if callable(batch_auth):
            try:
                confirmed = batch_auth(card, source_keys)
            except IssuerError as exc:
                raise IssuerError("Magic Gen1a: исходные ключи или UID не подтвердились "
                                  "обычным чтением; запись запрещена.") from exc
        else:
            confirmed = {}
            for sector, pair in enumerate(source_keys):
                rows = []
                for kind, key in zip(("A", "B"), pair):
                    self._guard(card)
                    try:
                        rows.append(self.reader.read_block(sector * 4 + 3, kind, key))
                    except IssuerError as exc:
                        raise IssuerError(
                            f"Magic Gen1a: исходный Key {kind} сектора {sector} не подтверждён "
                            "обычной аутентификацией; запись запрещена.") from exc
                confirmed[sector] = tuple(rows)
        for sector in range(16):
            trailer = image[sector * 4 + 3]
            for observed in confirmed[sector]:
                if len(observed) != 32 or observed[12:20].upper() != trailer[12:20]:
                    raise IssuerError(
                        f"Magic Gen1a: ответ трейлера сектора {sector} не совпал с "
                        "исходным ACL/GPB; запись запрещена.")
        self._mark(f"{phase.lower()}_block0")
        block0_hash = self._check_magic_block0(card, image[0])
        if self.trial_uid:
            trial = state.get("trial") or {}
            if (card.uid != self.trial_uid or trial.get("uid") != card.uid or
                    trial.get("block0_hash") != block0_hash):
                raise IssuerError("Тестовая карта или блок 0 не совпадает с закреплённым эталоном; запись запрещена.")
        self._last_factory_image = image
        return block0_hash

    def _preflight(self, card: Card, identity: CardIdentity, profile: str, state: dict,
                   *, allow_unlisted_clean: bool = False, phase: str = "PREFLIGHT") -> str:
        self._last_factory_image = None
        if not card.classic_1k:
            raise IssuerError("Тип карты не подтверждён для выбранного профиля.")
        if profile == LEGACY_FUDAN_BATCH:
            if identity.fingerprint != state["legacy"]["fingerprint"] or not identity.has_backdoor:
                raise IssuerError("Карта не соответствует типу текущей партии Fudan.")
        elif profile == CLEAN_MIFARE_1K:
            if (identity.has_backdoor or identity.magic_unknown or
                    identity.fingerprint.lower().startswith(("fudan ", "magic "))):
                raise IssuerError("Аппаратные особенности требуют отдельного SL1 для уязвимых карт.")
        elif profile == VULNERABLE_CLASSIC_1K:
            if not (identity.has_backdoor or identity.fingerprint.lower().startswith("fudan ")):
                raise IssuerError("Уязвимый тип карты не подтверждён для записи Classic 1K.")
        elif profile == OWNED_STOCK_REPREPARE:
            policy = state["owned_stock"]
            if (not policy["enabled"] or identity.fingerprint != policy["fingerprint"] or
                    (identity.has_backdoor or isinstance(identity, MagicIdentity) or
                     identity.fingerprint.lower().startswith("fudan ")) != policy["weak"]):
                raise IssuerError("Карта не соответствует активной политике собственной партии.")
        else:
            raise IssuerError("Неизвестный профиль выпуска.")

        known = {str(block): value for block, value in self.settings.sector1_blocks.items()
                 if value != ZERO}
        if not known:
            known = {block: value for block, value in state["legacy"]["allowed_data"].items()
                     if value != ZERO}
        allowed = (state["legacy"]["allowed_data"] if profile == LEGACY_FUDAN_BATCH else
                   state["owned_stock"]["allowed_data"] if profile == OWNED_STOCK_REPREPARE else
                   known)
        manufacturer = None
        legacy_markers = {int(block) for block, value in allowed.items() if value != ZERO}
        observed_markers: set[int] = set()
        self._mark(f"{phase.lower()}_factory_image")
        bulk_read = getattr(self.reader, "read_profile_image", None)
        image = (bulk_read(card, self.settings.factory_a,
                           progress=lambda sector: self.progress(
                               sector + 1, phase,
                               f"Проверено исходное состояние сектора {sector + 1}/16"))
                 if callable(bulk_read) else None)
        observed_image: dict[int, str] = {}
        if image is not None:
            self._mark(f"{phase.lower()}_profile_comparison")
        for sector in range(16):
            self.progress(sector, phase, f"Проверяем исходное состояние сектора {sector + 1}/16")
            if image is None:
                self._guard(card)
            rows = ({block: image[block] for block in range(sector * 4, sector * 4 + 4)}
                    if image is not None else
                    self.reader.read_sector(sector, "A", self.settings.factory_a))
            observed_image.update(rows)
            if image is None:
                self._guard(card)
            trailer = rows[sector * 4 + 3]
            if trailer[12:20] != FACTORY_ACL + "69" or trailer[20:32] != self.settings.factory_b:
                raise IssuerError(f"Сектор {sector}: исходные ключи или ACL не соответствуют профилю.")
            for block, value in rows.items():
                if block == 0:
                    manufacturer = value
                elif block % 4 != 3 and value not in {ZERO, allowed.get(str(block))}:
                    raise IssuerError(f"Блок {block}: данные неизвестного происхождения.")
                elif block % 4 != 3 and value != ZERO and value == allowed.get(str(block)):
                    observed_markers.add(block)
        self.progress(16, phase, "Исходное состояние всех 16 секторов проверено")
        if manufacturer is None:
            raise IssuerError("Заводской блок 0 не получен.")
        if not manufacturer.startswith(card.uid):
            raise IssuerError("Заводской блок 0 не соответствует UID карты.")
        block0_hash = hashlib.sha256(bytes.fromhex(manufacturer)).hexdigest()
        if profile in {LEGACY_FUDAN_BATCH, OWNED_STOCK_REPREPARE} and observed_markers != legacy_markers:
            raise IssuerError("Известные исходные данные партии неполные или отличаются; карта не допущена.")
        if profile in {CLEAN_MIFARE_1K, VULNERABLE_CLASSIC_1K} and observed_markers and observed_markers != legacy_markers:
            raise IssuerError("Известные данные представлены не полностью; карта может использоваться.")
        if phase == "PREFLIGHT":
            self._confirm_factory_keys(card)
        self._last_factory_image = observed_image
        return block0_hash

    def _confirm_factory_keys(self, card: Card) -> None:
        """A stock policy never treats trailer bytes as proof of Key B authentication."""
        authenticate = getattr(self.reader, "read_source_trailers", None)
        if not callable(authenticate):
            raise IssuerError("Iceman не поддерживает проверку обоих исходных ключей; переподготовка запрещена.")
        try:
            confirmed = authenticate(card, tuple(
                (self.settings.factory_a, self.settings.factory_b) for _ in range(16)))
        except IssuerError as exc:
            raise IssuerError("Не удалось подтвердить исходные Key A и Key B всех 16 секторов.") from exc
        if set(confirmed) != set(range(16)) or any(
                len(pair) != 2 or any(value[12:20] != FACTORY_ACL + "69" for value in pair)
                for pair in confirmed.values()):
            raise IssuerError("Исходные ключи или ACL партии подтверждены не полностью.")

    def capture_owned_stock(self, card: Card) -> tuple[str, int]:
        """Read-only enrollment of one owned batch pattern, without UID registration."""
        self._guard(card)
        if self.store.card_status(card.uid) is not None:
            raise IssuerError("Карта уже есть в истории выдачи; образец должен быть новым.")
        identity = self._identity(card)
        if not card.classic_1k or identity.magic_unknown:
            raise IssuerError("Тип карты для партии не подтверждён как Classic 1K.")
        read_image = getattr(self.reader, "read_profile_image", None)
        if not callable(read_image):
            raise IssuerError("Iceman не поддерживает полное чтение исходной памяти.")
        image = read_image(card, self.settings.factory_a)
        if set(image) != set(range(64)) or not image[0].startswith(card.uid):
            raise IssuerError("Память или UID образца прочитаны не полностью.")
        if any(image[n][12:20] != FACTORY_ACL + "69" or
               image[n][20:32] != self.settings.factory_b for n in range(3, 64, 4)):
            raise IssuerError("Исходные ACL или Key B образца не соответствуют заводскому состоянию.")
        self._confirm_factory_keys(card)
        other = read_image(card, self.settings.factory_a)
        if self._image_difference(image, other):
            raise IssuerError("Исходная память образца изменилась между проверками.")
        data = {n: value for n, value in image.items()
                if n != 0 and n % 4 != 3 and value != ZERO}
        weak = (identity.has_backdoor or isinstance(identity, MagicIdentity) or
                identity.fingerprint.lower().startswith("fudan "))
        self.store.configure_owned_stock(identity.fingerprint, data, weak=weak)
        return identity.fingerprint, len(data)

    def classify(self, card: Card, identity: CardIdentity | None = None,
                 state: dict | None = None) -> tuple[str, str]:
        """Read-only choice based on a complete factory image and approved rules."""
        self._guard(card)
        identity = identity or self._identity(card)
        state = state or self.store.snapshot()
        if not card.classic_1k:
            raise IssuerError("Тип карты не подтверждён для выпуска.")
        if isinstance(identity, MagicIdentity):
            magic_config = state.get("magic_test") or {}
            template_mismatch = None
            if magic_config.get("enabled") and len(magic_config.get("template") or {}) == 63:
                try:
                    return MAGIC_GEN1A_TEST, self._preflight_magic(card, state, phase="PREFLIGHT")
                except (Cancelled, ConnectionFailure):
                    raise
                except IssuerError as exc:
                    if self.trial_uid or "не совпадает с защищённым эталоном" not in str(exc):
                        raise
                    template_mismatch = str(exc)
            owned = state.get("owned_stock") or {}
            if owned.get("enabled") and owned.get("fingerprint") == identity.fingerprint:
                try:
                    return OWNED_STOCK_REPREPARE, self._preflight(
                        card, identity, OWNED_STOCK_REPREPARE, state)
                except (Cancelled, ConnectionFailure):
                    raise
                except IssuerError as exc:
                    template_mismatch = (template_mismatch + " " if template_mismatch else "") + str(exc)
            # A new, blank Gen1a can use ordinary Classic commands after the
            # same complete factory-key and block check as other weak media.
            try:
                return VULNERABLE_CLASSIC_1K, self._preflight(
                    card, identity, VULNERABLE_CLASSIC_1K, state)
            except IssuerError as exc:
                if template_mismatch:
                    raise IssuerError(template_mismatch + " " + str(exc)) from exc
                raise
        candidates = []
        owned = state.get("owned_stock") or {}
        if owned.get("enabled") and owned.get("fingerprint") == identity.fingerprint:
            candidates.append(OWNED_STOCK_REPREPARE)
        if (identity.fingerprint == state["legacy"]["fingerprint"] and identity.has_backdoor
                and any(value != ZERO for value in state["legacy"]["allowed_data"].values())):
            candidates.append(LEGACY_FUDAN_BATCH)
        if identity.has_backdoor or identity.fingerprint.lower().startswith("fudan "):
            candidates.append(VULNERABLE_CLASSIC_1K)
        elif not identity.magic_unknown:
            candidates.append(CLEAN_MIFARE_1K)
        if not candidates:
            raise IssuerError("Аппаратная разновидность карты не подтверждена для безопасной записи Classic 1K.")
        failures = []
        for profile in candidates:
            try:
                block0_hash = self._preflight(card, identity, profile, state)
                if profile == LEGACY_FUDAN_BATCH and not state["legacy"]["production_sl1_allowed"]:
                    raise IssuerError("Производственный SL1 на старой Fudan не разрешён политикой.")
                return profile, block0_hash
            except (Cancelled, ConnectionFailure):
                raise
            except IssuerError as exc:
                failures.append(str(exc))
        raise IssuerError("Карта не совпала с разрешённым исходным состоянием: " + " ".join(failures))

    def register_candidate(self, card: Card) -> str:
        """Admin-only read-only enrollment; approval of the batch is a separate step."""
        self._guard(card)
        identity = self.reader.inspect_identity(card)
        state = self.store.snapshot()
        block0_hash = self._preflight(card, identity, LEGACY_FUDAN_BATCH, state)
        self.store.register_fudan(card.uid, block0_hash, identity.fingerprint)
        return card.uid

    def register_clean_type(self, card: Card) -> str:
        """Authorize a clean type only after a complete read-only factory-state check."""
        self._guard(card)
        identity = self.reader.inspect_identity(card)
        self._preflight(card, identity, CLEAN_MIFARE_1K, self.store.snapshot(),
                        allow_unlisted_clean=True)
        self.store.allow_clean_fingerprint(identity.fingerprint)
        return identity.fingerprint

    def _resume_magic(self, card: Card, operation: str, state: dict) -> IssueResult:
        """Continue only when every block is baseline or the saved target image."""
        identity = self._identity(card)
        if not isinstance(identity, MagicIdentity):
            raise RecoveryRequired("Незавершённая Magic-карта больше не определяется как Gen1a.")
        record = state["cards"].get(card.uid)
        if not record or record.get("profile") != MAGIC_GEN1A_TEST:
            raise RecoveryRequired("Карта имеет незавершённый выпуск другого профиля.")
        saved = self.store.card_keys(card.uid)
        if saved is None or saved[0] not in {"PENDING", "PARTIAL"}:
            raise RecoveryRequired("Индивидуальные ключи незавершённой карты недоступны.")
        keys = saved[1]
        baseline = (state.get("magic_test") or {}).get("template") or {}
        if len(baseline) != 63:
            raise RecoveryRequired("Эталон тестовой партии Magic недоступен.")
        self.ledger.identity(operation, identity.fingerprint, True)
        self.ledger.profile(operation, MAGIC_GEN1A_TEST)
        image = self._magic_image(card, "RECOVERY")
        if self._check_magic_block0(card, image[0]) != record.get("block0_hash"):
            raise RecoveryRequired("Блок 0 незавершённой карты изменился.")
        complete = []
        for block in range(1, 64):
            sector = block // 4
            target = keys[sector][0] + "0870FF69" + keys[sector][1] if block % 4 == 3 else ZERO
            actual = image[block]
            if actual not in {baseline.get(str(block)), target}:
                raise RecoveryRequired(f"Блок {block} отличается и от эталона, и от сохранённого результата.")
            if block % 4 == 3:
                complete.append(actual == target)
        proofs: list[IssueSectorProof] = []
        for sector, is_complete in enumerate(complete):
            self.progress(sector, "RECOVERY", f"Magic Gen1a: восстанавливаем сектор {sector + 1}/16")
            self._guard(card)
            key_a, key_b = keys[sector]
            trailer = sector * 4 + 3
            if not is_complete:
                if self.reader.read_magic_block(card, trailer) != baseline[str(trailer)]:
                    raise RecoveryRequired(f"Сектор {sector}: исходный трейлер изменился перед восстановлением.")
                self.magic_adapter.write_trailer(self.reader, card, sector,
                                                 key_a + "0870FF69" + key_b)
            proofs.append(self._verify_sector(card, sector, key_a, key_b,
                                              verify_all_data=True))
            self.ledger.sector(operation, sector, "VERIFIED")
        block0_data = self.reader.read_magic_block(card, 0)
        if self._check_magic_block0(card, block0_data) != record["block0_hash"]:
            raise RecoveryRequired("Блок 0 изменился при восстановлении.")
        self.store.mark(card.uid, "ISSUED")
        self.ledger.finish(operation, "ISSUED")
        return IssueResult(card.uid, MAGIC_GEN1A_TEST, identity.fingerprint, True,
                           "MAGIC_GEN1A", tuple(proofs), block0_data)

    def _resume_factory_before_trailers(self, card: Card, operation: str, state: dict,
                                        profile: str) -> IssueResult:
        """Resume only while factory trailers and saved source evidence remain intact.

        A card with even one changed/unknown trailer is deliberately left for
        manual recovery. This path never generates another set of keys.
        """
        record = state["cards"].get(card.uid) or {}
        if profile == OWNED_STOCK_REPREPARE and record.get("data_policy") != "preserve":
            raise RecoveryRequired("Незавершённая карта создана старой политикой очистки. "
                                   "Автоматическая запись данных запрещена; отложите карту для разбора.")
        if profile == LEGACY_FUDAN_BATCH and not state["legacy"]["production_sl1_allowed"]:
            raise RecoveryRequired("Продолжение с производственным SL1 на Fudan требует "
                                   "явного разрешения политики в настройках.")
        identity = self._identity(card)
        if (record.get("profile") != profile or
                identity.fingerprint != record.get("fingerprint") or
                not card.classic_1k):
            raise RecoveryRequired("Тип незавершённой карты не совпадает с сохранённой записью.")
        if (profile == LEGACY_FUDAN_BATCH and
                (identity.fingerprint != state["legacy"]["fingerprint"] or not identity.has_backdoor)):
            raise RecoveryRequired("Тип незавершённой карты не совпадает с сохранённой партией Fudan.")
        if (profile == VULNERABLE_CLASSIC_1K and
                not (identity.has_backdoor or identity.fingerprint.lower().startswith("fudan "))):
            raise RecoveryRequired("Аппаратные признаки уязвимой карты изменились.")
        if profile == OWNED_STOCK_REPREPARE and (
                not state["owned_stock"]["enabled"] or
                identity.fingerprint != state["owned_stock"]["fingerprint"] or
                (identity.has_backdoor or isinstance(identity, MagicIdentity) or
                 identity.fingerprint.lower().startswith("fudan ")) != state["owned_stock"]["weak"]):
            raise RecoveryRequired("Политика собственной партии изменилась после прерывания.")
        if (profile == CLEAN_MIFARE_1K and
                (identity.has_backdoor or identity.magic_unknown or
                 identity.fingerprint.lower().startswith(("fudan ", "magic ")))):
            raise RecoveryRequired("Аппаратные признаки чистой Classic 1K изменились.")
        if self.store.auto_readiness(profile):
            raise RecoveryRequired("Профиль карты больше не готов к восстановлению.")
        saved = self.store.card_keys(card.uid)
        if saved is None or saved[0] not in {"PENDING", "PARTIAL"}:
            raise RecoveryRequired("Сохранённые индивидуальные ключи недоступны.")
        keys = saved[1]
        sl1 = (state["vulnerable"]["sl1"] if profile == VULNERABLE_CLASSIC_1K or
               profile == OWNED_STOCK_REPREPARE and state["owned_stock"]["weak"]
               else state["sl1"])
        if (record.get("version") != sl1["version"] or
                keys[13][0 if sl1["kind"] == "A" else 1] != sl1["key"]):
            raise RecoveryRequired("Настройка SL1 изменилась после прерванной выдачи.")
        self.ledger.identity(operation, identity.fingerprint,
                             identity.has_backdoor or identity.magic_unknown)
        self.ledger.profile(operation, profile)
        self.ledger.profile_version(operation, record["version"])
        self._mark("recovery_factory_image")
        self._guard(card)
        image = self.reader.read_profile_image(card, self.settings.factory_a)
        if set(image) != set(range(64)):
            raise RecoveryRequired("Исходная память карты прочитана не полностью.")
        if (not image[0].startswith(card.uid) or
                hashlib.sha256(bytes.fromhex(image[0])).hexdigest() != record.get("block0_hash")):
            raise RecoveryRequired("UID или блок 0 не совпадает с сохранённой картой.")
        known = {str(block): value for block, value in self.settings.sector1_blocks.items()
                 if value != ZERO}
        if not known:
            known = {block: value for block, value in state["legacy"]["allowed_data"].items()
                     if value != ZERO}
        allowed = (state["legacy"]["allowed_data"] if profile == LEGACY_FUDAN_BATCH else
                   state["owned_stock"]["allowed_data"] if profile == OWNED_STOCK_REPREPARE else known)
        expected = dict(image)
        preserve = record.get("data_policy", "legacy_clear" if profile == LEGACY_FUDAN_BATCH
                              else "preserve") == "preserve"
        saved_hashes = record.get("source_hashes") or {}
        observed_known: set[int] = set()
        for block in range(1, 64):
            actual = image[block]
            if block % 4 == 3:
                if (actual[12:20] != FACTORY_ACL + "69" or
                        actual[20:32] != self.settings.factory_b):
                    raise RecoveryRequired(f"Сектор {block // 4}: трейлер не в заводском состоянии; "
                                           "автоматическое продолжение запрещено.")
            elif actual not in {ZERO, allowed.get(str(block))}:
                raise RecoveryRequired(f"Блок {block}: содержимое не совпадает с эталоном партии "
                                       "или подтверждённой очисткой.")
            elif actual != ZERO:
                observed_known.add(block)
                if not preserve:
                    expected[block] = ZERO
            if preserve and block % 4 != 3 and saved_hashes:
                digest = hashlib.sha256(bytes.fromhex(actual)).hexdigest()
                if digest != saved_hashes.get(str(block)):
                    raise RecoveryRequired(f"Блок {block}: исходные данные изменились после прерывания.")
        if preserve and observed_known and observed_known != {
                int(block) for block, value in allowed.items() if value != ZERO}:
            raise RecoveryRequired("Известные данные представлены не полностью; восстановление запрещено.")
        if preserve:
            self._confirm_factory_keys(card)
        # The factory image proves that no trailer was changed, even if an
        # earlier process crashed between a write and its SQLite checkpoint.
        for block in range(1, 64):
            if preserve or block % 4 == 3 or image[block] == ZERO:
                continue
            if self.stop():
                raise Cancelled("Операция остановлена до очистки блока.")
            self.progress(block // 4, "RECOVERY", f"Очищаем известные данные блока {block}")
            self._mark(f"recovery_clear_{block:02d}")
            self.reader.clear_known_profile_block(card, block, image[block], self.settings.factory_a)
        self._mark("recovery_recheck_data")
        checked = self.reader.read_profile_image(card, self.settings.factory_a)
        difference = self._image_difference(expected, checked)
        if difference:
            raise RecoveryRequired(f"Память изменилась при восстановлении; "
                                   f"несовпадающие блоки: {difference}.")
        if not preserve and any(checked[block] != ZERO for block in range(1, 64) if block % 4 != 3):
            raise RecoveryRequired("Данные карты перед записью ключей не пусты.")
        proofs: list[IssueSectorProof] = []
        for sector, (key_a, key_b) in enumerate(keys):
            if self.stop():
                raise Cancelled("Операция остановлена до записи сектора.")
            self.progress(sector, "RECOVERY", f"Записываем и проверяем сектор {sector + 1}/16")
            self._guard(card)
            one_sector = getattr(self.reader, "write_and_verify_profile_sector", None)
            if callable(one_sector):
                self._mark(f"recovery_write_and_proof_{sector:02d}")
                batched = one_sector(card, sector, (key_a, key_b),
                                     (self.settings.factory_a, self.settings.factory_b))
                proof = self._verify_sector(card, sector, key_a, key_b, batched=batched)
            else:
                self.reader.write_profile_trailer(
                    sector * 4 + 3, "A", self.settings.factory_a,
                    key_a + "0870FF69" + key_b)
                self._guard(card)
                proof = self._verify_sector(card, sector, key_a, key_b)
            proofs.append(proof)
            self.ledger.sector(operation, sector, "VERIFIED")
            self.progress(sector + 1, "SECTOR_VERIFIED",
                          f"Сектор {sector + 1}/16: Key A/B и ACL проверены")
        if self.reader.identify() != card:
            raise RecoveryRequired("UID изменился после восстановления.")
        if isinstance(identity, MagicIdentity) and self._check_magic_block0(
                card, self.reader.read_magic_block(card, 0)) != record["block0_hash"]:
            raise RecoveryRequired("Magic Gen1a: блок 0 изменился после восстановления.")
        self.store.mark(card.uid, "ISSUED")
        self.ledger.finish(operation, "ISSUED")
        hardware_limited = (profile == VULNERABLE_CLASSIC_1K or identity.has_backdoor or
                            identity.magic_unknown)
        return IssueResult(card.uid, profile, identity.fingerprint, hardware_limited,
                           "MAGIC_GEN1A" if isinstance(identity, MagicIdentity) else
                           "BACKDOOR" if identity.has_backdoor else
                           "FUDAN_RISK" if profile == VULNERABLE_CLASSIC_1K else
                           "NONE", tuple(proofs), image[0],
                           tuple(sorted(observed_known)) if preserve else ())

    def verify_issued(self, card: Card) -> IssuedCheck:
        """Read-only check of a registered card against DPAPI and SQLite evidence."""
        from .diagnostics import DiagnosticEngine

        state = self.store.snapshot()
        saved = state.get("cards", {}).get(card.uid)
        if not saved or saved.get("status") != "ISSUED":
            raise IssuerError("Для UID нет завершённой выдачи в защищённом хранилище.")
        profile = saved.get("profile", "")
        stored = self.store.card_keys(card.uid)
        if stored is None or stored[0] != "ISSUED":
            raise IssuerError("Сохранённые ключи выданной карты недоступны.")
        if len(stored[1]) != 16:
            raise IssuerError("В защищённом хранилище нет всех 32 ключей выданной карты.")
        ledger_ok = self.ledger.confirmed_issue(card.uid, profile)
        engine = DiagnosticEngine(
            self.reader, self.settings, self.store,
            progress=lambda report, message: self.progress(
                len(report.sectors), "VERIFY_ISSUED", message), stop=self.stop)
        report = engine.run()
        differences = []
        if not ledger_ok:
            differences.append("SQLite: завершённая выдача и 16 проверенных секторов не найдены")
        if report.uid != card.uid:
            differences.append("UID при повторной проверке не совпал")
        if report.state != "COMPLETED" or report.errors:
            differences.append("диагностика не завершилась: " + (report.reason or "; ".join(report.errors)))
        if len(report.sectors) != 16:
            differences.append(f"проверено секторов {len(report.sectors)}/16")
        for sector in report.sectors:
            expected_a, expected_b = stored[1][sector.number]
            if sector.key_a_value != expected_a or sector.key_b_value != expected_b:
                differences.append(f"сектор {sector.number}: проверены не сохранённые Key A/B")
            for kind, status in (("A", sector.key_a), ("B", sector.key_b)):
                if status != "Успешная аутентификация":
                    differences.append(f"сектор {sector.number}: Key {kind} — {status}")
            if sector.acl != "0870FF" or sector.gpb != "69":
                differences.append(f"сектор {sector.number}: ACL/GPB отличаются от профиля")
            for block in sector.blocks[:-1]:
                if block.number != 0 and not block.access.startswith("Чтение запрещено ACL"):
                    differences.append(f"блок {block.number}: запрет обычного чтения не подтверждён")
        if profile == MAGIC_GEN1A_TEST and report.initial_state != "Ранее выдана Card Issuer; состояние подтверждено":
            differences.append("аппаратный снимок Magic: " + report.initial_state_reason)
        if differences:
            return IssuedCheck(False, "; ".join(differences), report, profile)
        reason = ("Все 16 секторов, 32 ключа, ACL/GPB, блоки и UID совпали с записью выдачи."
                  if profile == MAGIC_GEN1A_TEST else
                  "Все 16 секторов, 32 ключа, ACL/GPB и запрет обычного чтения подтверждены; "
                  "содержимое закрытых блоков повторно не читается.")
        return IssuedCheck(True, reason, report, profile)

    def issue(self, card: Card) -> IssueResult:
        timing = CardTiming(self.reader, "ISSUE")
        self._timing = timing
        result = None
        try:
            result = self._issue_impl(card)
            return result
        finally:
            timing.finish(card.uid, "ISSUED" if result is not None else "FAILED_OR_REJECTED")
            self._timing = None

    def _issue_impl(self, card: Card) -> IssueResult:
        self._mark("readiness_and_history")
        if self.trial_uid:
            trial = self.store.snapshot().get("trial") or {}
            if card.uid != self.trial_uid or trial.get("uid") != self.trial_uid:
                raise IssuerError("Этот проверочный EXE допускает только карту UID 5E70303D.")
            if self.store.card_status(card.uid) in {"PENDING", "PARTIAL", "QUARANTINED"}:
                raise RecoveryRequired("Испытание прервано. Автоматическое продолжение записи отключено; нужна проверка карты.")
        missing = self.store.auto_readiness(MAGIC_GEN1A_TEST if self.trial_uid else None)
        if missing:
            raise IssuerError(" ".join(missing))
        state = self.store.snapshot()
        if self.store.card_status(card.uid) == "ISSUED":
            raise AlreadyIssued("Ключ уже зарегистрирован; повторная запись не выполняется.")
        if self.reader.port is None or not self.reader.allow_write:
            raise IssuerError("Proxmark3 не подключён в разрешённом режиме записи.")
        initial_sl1 = (state["magic_test"]["sl1"] if self.trial_uid else state["sl1"])
        self._mark("sqlite_start")
        operation = self.ledger.start(card.uid, operator="local", profile="AUTO",
                                      version=initial_sl1["version"], port=self.reader.port)
        writes = 0
        reserved = False
        try:
            self._mark("detect_and_type")
            self.progress(0, "IDENTIFYING", "Определяем тип карты и проверяем аппаратные особенности")
            self._guard(card)
            status = self.store.card_status(card.uid)
            if status == "ISSUED":
                raise AlreadyIssued("Ключ уже зарегистрирован. Снимите карту.")
            if status in {"PENDING", "PARTIAL", "QUARANTINED"}:
                if status in {"PENDING", "PARTIAL"} and (
                        state["cards"].get(card.uid) or {}).get("profile") == MAGIC_GEN1A_TEST:
                    reserved = True
                    return self._resume_magic(card, operation, state)
                resumable = (state["cards"].get(card.uid) or {}).get("profile")
                if status in {"PENDING", "PARTIAL"} and resumable in {
                        LEGACY_FUDAN_BATCH, CLEAN_MIFARE_1K, VULNERABLE_CLASSIC_1K,
                        OWNED_STOCK_REPREPARE}:
                    reserved = True
                    return self._resume_factory_before_trailers(card, operation, state, resumable)
                raise RecoveryRequired("Карта имеет незавершённый выпуск. Отложите её для администратора.")
            identity = self._identity(card)
            if self.trial_uid and not isinstance(identity, MagicIdentity):
                raise IssuerError("Тестовая сборка допускает только подтверждённую Magic Gen1a.")
            self.progress(0, "IDENTIFIED", f"Тип носителя: {identity.fingerprint}")
            self._mark("sqlite_identity")
            self.ledger.identity(operation, identity.fingerprint,
                                 identity.has_backdoor or identity.magic_unknown)
            self._mark("initial_state_and_source_keys")
            profile, block0_hash = self.classify(card, identity, state)
            profile_missing = self.store.auto_readiness(profile)
            if profile_missing:
                raise IssuerError(" ".join(profile_missing))
            self.ledger.profile(operation, profile)
            if profile == MAGIC_GEN1A_TEST and not self.trial_uid:
                self.ledger.profile_version(operation, state["magic_test"]["sl1"]["version"])
            elif profile == VULNERABLE_CLASSIC_1K:
                self.ledger.profile_version(operation, state["vulnerable"]["sl1"]["version"])
            elif profile == OWNED_STOCK_REPREPARE:
                sl1 = (state["vulnerable"]["sl1"] if state["owned_stock"]["weak"] else state["sl1"])
                self.ledger.profile_version(operation, sl1["version"])
            name = ("старая партия" if profile == LEGACY_FUDAN_BATCH else
                    "собственная партия с разрешённой очисткой известных данных"
                    if profile == OWNED_STOCK_REPREPARE else
                    "пустая карта с отдельным SL1" if profile == VULNERABLE_CLASSIC_1K else
                    "тестовая партия Magic Gen1a" if profile == MAGIC_GEN1A_TEST else "чистая карта")
            self.progress(16, "PREFLIGHT", f"Исходное состояние проверено: {name}")
            # A fresh full preflight immediately before reserving secrets and writing.
            self._mark("prewrite_recheck")
            self._guard(card)
            rechecked = (self._preflight_magic(card, state, phase="RECHECK")
                         if profile == MAGIC_GEN1A_TEST else
                         self._preflight(card, identity, profile, state, phase="RECHECK"))
            if rechecked != block0_hash:
                raise IssuerError("Заводской блок карты изменился перед записью.")
            block0_data = (self.reader.read_magic_block(card, 0) if profile == MAGIC_GEN1A_TEST
                           else self.reader.read_block(0, "A", self.settings.factory_a))
            if hashlib.sha256(bytes.fromhex(block0_data)).hexdigest() != block0_hash:
                raise IssuerError("Блок 0 изменился перед записью.")
            self.progress(0, "RESERVING", "Готовим индивидуальные ключи для этой карты")
            self._mark("dpapi_reserve")
            source_image = self._last_factory_image
            if source_image is None or set(source_image) != set(range(64)):
                raise IssuerError("Исходные блоки не прочитаны полностью; запись запрещена.")
            source_hashes = {block: hashlib.sha256(bytes.fromhex(source_image[block])).hexdigest()
                             for block in range(1, 64) if block % 4 != 3}
            keys = self.store.reserve(
                card.uid, profile, identity.fingerprint, block0_hash,
                source_hashes=source_hashes,
                data_policy="legacy_clear" if profile == LEGACY_FUDAN_BATCH else "preserve")
            reserved = True

            # Preserve known data. Only the explicitly enabled legacy cleanup
            # path writes data blocks; owned-stock issuance changes trailers.
            self._mark("prepare_data")
            bulk_magic = getattr(self.reader, "read_magic_image", None)
            preparation_image = (bulk_magic(card) if profile == MAGIC_GEN1A_TEST and callable(bulk_magic)
                                 else self._last_factory_image if profile != MAGIC_GEN1A_TEST else None)
            # Keep the captured source immutable. Only a successfully read-back
            # clear may change the expected image used for the final gate.
            expected_after_clear = dict(preparation_image) if preparation_image is not None else None
            clear_data = profile == LEGACY_FUDAN_BATCH
            preserved_data_blocks = tuple(sorted(
                block for block, value in (preparation_image or {}).items()
                if block != 0 and block % 4 != 3 and value != ZERO)) if not clear_data else ()
            if profile == MAGIC_GEN1A_TEST and preparation_image is not None:
                template = state["magic_test"]["template"]
                if (self._check_magic_block0(card, preparation_image[0]) != block0_hash or
                        any(preparation_image[block] != template[str(block)] for block in range(1, 64))):
                    raise IssuerError("Magic Gen1a: состояние изменилось после резервирования ключей; запись запрещена.")
            for sector in range(16):
                self.progress(sector, "PREPARING", (
                    f"Проверяем известные данные без очистки сектора {sector + 1}/16" if not clear_data else
                    f"Проверяем и очищаем разрешённые данные сектора {sector + 1}/16"))
                if preparation_image is None:
                    self._guard(card)
                rows = ({block: preparation_image[block] for block in range(sector * 4, sector * 4 + 4)}
                        if preparation_image is not None else
                        self.reader.read_magic_sector(card, sector) if profile == MAGIC_GEN1A_TEST else
                        self.reader.read_sector(sector, "A", self.settings.factory_a))
                if preparation_image is None:
                    self._guard(card)
                for block in range(sector * 4, sector * 4 + 3):
                    if block == 0 or rows[block] == ZERO:
                        continue
                    if profile == MAGIC_GEN1A_TEST:
                        raise IssuerError(f"Magic Gen1a: блок {block} содержит данные; запись запрещена.")
                    if not clear_data:
                        continue
                    fast_clear = getattr(self.reader, "clear_known_profile_block", None)
                    if callable(fast_clear):
                        if self.stop():
                            raise Cancelled("Операция остановлена до очистки блока.")
                        writes += 1
                        self._mark(f"data_clear_{block:02d}")
                        fast_clear(card, block, rows[block], self.settings.factory_a)
                        if expected_after_clear is not None:
                            expected_after_clear[block] = ZERO
                        self._mark("prepare_data")
                        continue
                    # The full preflight proved the batch. Re-read only a block
                    # that will actually be cleared, immediately before writing.
                    if preparation_image is not None:
                        self._guard(card)
                        if self.reader.read_block(block, "A", self.settings.factory_a) != rows[block]:
                            raise IssuerError(f"Блок {block}: данные изменились перед очисткой.")
                        self._guard(card)
                    writes += 1
                    self._mark(f"data_clear_{block:02d}")
                    self.reader.write_block(block, "A", self.settings.factory_a, ZERO)
                    self._guard(card)
                    if self.reader.read_block(block, "A", self.settings.factory_a) != ZERO:
                        raise IssuerError(f"Блок {block}: очистка не подтверждена.")
                    if expected_after_clear is not None:
                        expected_after_clear[block] = ZERO
                    self._guard(card)
                    self._mark("prepare_data")
            self.progress(16, "PREPARING", "Данные всех 16 секторов подготовлены")

            # No trailer changes until the complete data image has been checked.
            self._mark("recheck_data")
            bulk_profile = getattr(self.reader, "read_profile_image", None)
            checked_image = (bulk_magic(card, progress=lambda sector: self.progress(
                                sector + 1, "CHECKING_DATA",
                                f"Повторно прочитан сектор {sector + 1}/16"))
                             if profile == MAGIC_GEN1A_TEST and callable(bulk_magic)
                             else bulk_profile(card, self.settings.factory_a,
                                               progress=lambda sector: self.progress(
                                                   sector + 1, "CHECKING_DATA",
                                                   f"Повторно прочитан сектор {sector + 1}/16"))
                             if profile != MAGIC_GEN1A_TEST and callable(bulk_profile) else None)
            if expected_after_clear is not None and checked_image is not None:
                difference = self._image_difference(expected_after_clear, checked_image)
                if difference:
                    raise IssuerError(f"{profile}: память изменилась перед записью трейлеров; "
                                      f"несовпадающие блоки: {difference}.")
            for sector in range(16):
                self.progress(sector, "CHECKING_DATA", f"Повторно проверяем данные сектора {sector + 1}/16")
                if checked_image is None:
                    self._guard(card)
                rows = ({block: checked_image[block] for block in range(sector * 4, sector * 4 + 4)}
                        if checked_image is not None else
                        self.reader.read_magic_sector(card, sector) if profile == MAGIC_GEN1A_TEST else
                        self.reader.read_sector(sector, "A", self.settings.factory_a))
                if clear_data and any(rows[block] != ZERO for block in range(
                        sector * 4, sector * 4 + 3) if block != 0):
                    raise IssuerError(f"Сектор {sector}: данные перед установкой ACL не подтверждены.")
                if checked_image is None:
                    self._guard(card)
            self.progress(16, "CHECKING_DATA", "Данные всех 16 секторов подтверждены")

            proofs: list[IssueSectorProof] = []
            for sector, (key_a, key_b) in enumerate(keys):
                self.progress(sector, "VERIFYING", f"Записываем ключи и ACL сектора {sector + 1}/16; проверяем защиту")
                trailer = key_a + "0870FF69" + key_b
                writes += 1
                one_sector = (getattr(self.reader, "write_and_verify_profile_sector", None)
                              if profile != MAGIC_GEN1A_TEST else None)
                if callable(one_sector):
                    if self.stop():
                        raise Cancelled("Операция остановлена до записи сектора.")
                    self._mark(f"guard_before_write_{sector:02d}")
                    self._guard(card)
                    self._mark(f"write_and_physical_proof_{sector:02d}")
                    batched = one_sector(
                        card, sector, (key_a, key_b),
                        (self.settings.factory_a, self.settings.factory_b))
                    self._mark(f"validate_proof_{sector:02d}")
                    proof = self._verify_sector(card, sector, key_a, key_b,
                                                batched=batched)
                else:
                    self._mark(f"guard_before_write_{sector:02d}")
                    self._guard(card)
                    self._mark(f"trailer_write_and_readback_{sector:02d}")
                    if profile == MAGIC_GEN1A_TEST:
                        self.magic_adapter.write_trailer(self.reader, card, sector, trailer)
                    else:
                        self.reader.write_profile_trailer(sector * 4 + 3, "A", self.settings.factory_a, trailer)
                    self._mark(f"guard_after_write_{sector:02d}")
                    self._guard(card)
                    self._mark(f"verify_keys_acl_and_access_{sector:02d}")
                    proof = self._verify_sector(card, sector, key_a, key_b,
                                                verify_all_data=profile == MAGIC_GEN1A_TEST)
                proofs.append(proof)
                self._mark(f"sqlite_sector_{sector:02d}")
                self.ledger.sector(operation, sector, "VERIFIED")
                self.progress(sector + 1, "SECTOR_VERIFIED",
                              f"Сектор {sector + 1}/16: Key A/B, ACL и чтение данных проверены")
            self.progress(16, "VERIFYING", "Ключи и ACL всех 16 секторов проверены")

            self.progress(16, "FINALIZING", "Проверяем UID и сохраняем результат в журнал")
            self._mark("final_uid_and_block0")
            if self.reader.identify() != card:
                raise IssuerError("Карта не подтверждена после записи всех секторов.")
            if isinstance(identity, MagicIdentity):
                block0_data = self.reader.read_magic_block(card, 0)
                if self._check_magic_block0(card, block0_data) != block0_hash:
                    raise IssuerError("Magic Gen1a: блок 0 изменился во время выпуска.")
            self._mark("dpapi_finish")
            self.store.mark(card.uid, "ISSUED")
            try:
                self._mark("sqlite_finish")
                self.ledger.finish(operation, "ISSUED")
            except Exception:
                # The card is already verified and the protected key store is authoritative.
                raise IssuerError("Карта выпущена, но запись истории не подтверждена. Передайте её администратору.")
            return IssueResult(card.uid, profile, identity.fingerprint,
                               profile == VULNERABLE_CLASSIC_1K or identity.has_backdoor or
                               identity.magic_unknown,
                               "MAGIC_GEN1A" if isinstance(identity, MagicIdentity) else
                               "BACKDOOR" if identity.has_backdoor else
                               "FUDAN_RISK" if profile == VULNERABLE_CLASSIC_1K else
                               "MAGIC_UNKNOWN" if identity.magic_unknown else "",
                               tuple(proofs), block0_data, preserved_data_blocks)
        except Exception as exc:
            if reserved and self.store.card_status(card.uid) != "ISSUED":
                try:
                    self.store.mark(card.uid, "PARTIAL")
                except IssuerError:
                    pass  # Ledger still records uncertainty; no automatic retry.
            result = "PARTIAL" if reserved or writes else "REJECTED"
            reason = "WRITE_INTERRUPTED" if reserved or writes else "PREFLIGHT"
            try:
                self.ledger.finish(operation, result, reason)
            except IssuerError:
                pass
            if isinstance(exc, IssuerError):
                raise
            raise IssuerError("Выпуск прерван внутренней ошибкой; карта требует проверки.") from None

    def _verify_sector(self, card: Card, sector: int, key_a: str, key_b: str,
                       *, verify_all_data: bool = False,
                       batched: dict[tuple[int, str, str], str | IssuerError] | None = None) -> IssueSectorProof:
        trailer = sector * 4 + 3
        batch_read = getattr(self.reader, "read_verification_sector", None)
        if batched is None and callable(batch_read):
            batched = batch_read(card, sector, (key_a, key_b),
                                 (self.settings.factory_a, self.settings.factory_b),
                                 verify_all_data=verify_all_data)

        def read(block: int, kind: str, key: str) -> str:
            if batched is None:
                self._guard(card)
                return self.reader.read_block(block, kind, key)
            value = batched[block, kind, key]
            if isinstance(value, IssuerError):
                raise value
            return value

        acl, gpb = "", ""
        for kind, key in (("A", key_a), ("B", key_b)):
            value = read(trailer, kind, key)
            if value[12:20] != "0870FF69":
                raise IssuerError(f"Сектор {sector}: права доступа не подтверждены.")
            acl, gpb = value[12:18], value[18:20]
        for kind, factory in (("A", self.settings.factory_a), ("B", self.settings.factory_b)):
            try:
                read(trailer, kind, factory)
            except AuthFailure:
                pass
            else:
                raise IssuerError(f"Сектор {sector}: заводской ключ {kind} всё ещё действует.")
        data_blocks = tuple(range(sector * 4 + (1 if sector == 0 else 0), trailer))
        checked = data_blocks if verify_all_data else data_blocks[:1]
        for block in checked:
            try:
                read(block, "A", key_a)
            except ReadDenied:
                pass
            else:
                raise IssuerError(f"Сектор {sector}, блок {block}: обычное чтение данных не закрыто.")
        if batched is None:
            self._guard(card)
        return IssueSectorProof(sector, key_a, key_b, acl, gpb, data_blocks, checked, True)
