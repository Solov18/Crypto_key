"""Operator-facing states for the continuous issuance screen."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class IssuanceState(str, Enum):
    NO_DEVICE = "NO_DEVICE"
    READY = "READY"
    WAITING = "WAITING"
    REMOVE = "REMOVE"
    DETECTING = "DETECTING"
    PREFLIGHT = "PREFLIGHT"
    WRITING = "WRITING"
    VERIFYING = "VERIFYING"
    SUCCESS = "SUCCESS"
    ALREADY_ISSUED = "ALREADY_ISSUED"
    WARNING = "WARNING"
    UNCONFIRMED = "UNCONFIRMED"
    ERROR = "ERROR"
    STOPPED = "STOPPED"


@dataclass(frozen=True)
class IssuanceView:
    title: str
    icon: str
    color: str
    instruction: str


_VIEWS = {
    IssuanceState.NO_DEVICE: IssuanceView(
        "Proxmark3 не подключён", "○", "#66717b", "Подключите считыватель и дождитесь подтверждения связи."),
    IssuanceState.READY: IssuanceView(
        "Готово к выдаче", "○", "#236082", "Уберите карту и нажмите «Начать выдачу»."),
    IssuanceState.WAITING: IssuanceView(
        "Приложите ключ", "○", "#236082", "Приложите один ключ и дождитесь результата."),
    IssuanceState.REMOVE: IssuanceView(
        "Уберите ключ со считывателя", "↗", "#9a6800", "Дождитесь пустого считывателя, затем приложите следующий ключ."),
    IssuanceState.DETECTING: IssuanceView(
        "Определяем тип карты", "◉", "#236082", "Не убирайте ключ до окончания проверки."),
    IssuanceState.PREFLIGHT: IssuanceView(
        "Проверяем исходное состояние", "◉", "#236082", "Проверяем допуск карты и все 16 секторов; не убирайте ключ."),
    IssuanceState.WRITING: IssuanceView(
        "Записываем ключи и настройки доступа", "◉", "#236082", "Критическая запись выполняется; не убирайте ключ."),
    IssuanceState.VERIFYING: IssuanceView(
        "Проверяем Key A/B и ACL", "◉", "#236082", "Проверяем результат на физической карте; не убирайте ключ."),
    IssuanceState.SUCCESS: IssuanceView(
        "Ключ готов — уберите карту", "✓", "#146644", "Уберите карту. После пустого считывателя приложите следующий ключ."),
    IssuanceState.ALREADY_ISSUED: IssuanceView(
        "Ключ уже выдан — повторная запись не требуется", "ⓘ", "#9a6800",
        "Уберите карту. Запись не выполнялась."),
    IssuanceState.WARNING: IssuanceView(
        "Карта не подходит для выдачи", "!", "#9a6800",
        "Уберите карту и отложите её для проверки. Другую карту приложите после пустого считывателя."),
    IssuanceState.UNCONFIRMED: IssuanceView(
        "Считывание карты не подтверждено", "!", "#9a6800",
        "Уберите карту, дождитесь пустого считывателя и приложите один ключ снова."),
    IssuanceState.ERROR: IssuanceView(
        "Выдача не выполнена", "×", "#9b352e",
        "Уберите карту и отложите её. Проверьте указанную причину перед продолжением."),
    IssuanceState.STOPPED: IssuanceView(
        "Выдача остановлена", "■", "#66717b", "Для продолжения нажмите «Начать выдачу»."),
}


def issuance_view(state: IssuanceState) -> IssuanceView:
    return _VIEWS[state]
