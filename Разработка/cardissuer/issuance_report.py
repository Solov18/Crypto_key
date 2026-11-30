"""Present the evidence collected during issuance without another card operation."""
from __future__ import annotations

from .diagnostics import BlockResult, DiagnosticReport, SectorResult
from .model import acl_conditions
from .production import IssueResult
from .production_store import MAGIC_GEN1A_TEST


def report_from_issue(result: IssueResult) -> DiagnosticReport:
    if len(result.sectors) != 16 or {proof.number for proof in result.sectors} != set(range(16)):
        raise ValueError("Issuance result lacks a complete 16-sector proof")
    sectors = []
    for proof in sorted(result.sectors, key=lambda item: item.number):
        trailer = proof.number * 4 + 3
        expected_data = tuple(range(proof.number * 4 + (1 if proof.number == 0 else 0), trailer))
        if (len(proof.key_a) != 12 or len(proof.key_b) != 12 or
                proof.acl != "0870FF" or proof.gpb != "69" or
                proof.data_blocks != expected_data or
                not set(proof.denied_data_blocks).issubset(expected_data) or
                not proof.factory_keys_rejected):
            raise ValueError("Issuance proof is incomplete")
        blocks = []
        for number in range(proof.number * 4, trailer):
            if number == 0:
                blocks.append(BlockResult(number, "UID", data=result.block0_data,
                                          access="Блок 0 сохранён; UID подтверждён после записи",
                                          method="PREFLIGHT_AND_FINAL"))
            elif number in proof.denied_data_blocks:
                blocks.append(BlockResult(number, "Данные", access=(
                    "Чтение запрещено ACL; содержимое до записи подтверждено, "
                    "после записи физически не проверено" if number in result.preserved_data_blocks else
                    "Чтение запрещено ACL"), method="ISSUANCE_VERIFY"))
            else:
                blocks.append(BlockResult(number, "Данные",
                                          access=("До записи содержимое подтверждено и команда записи блока "
                                                  "не выполнялась; после закрытия ACL не проверено"
                                                  if number in result.preserved_data_blocks else
                                                  "До записи пустой; отдельное чтение после записи "
                                                  "не проверено, запрет следует из ACL"),
                                          method="PREFLIGHT_AND_ACL"))
        blocks.append(BlockResult(trailer, "Трейлер",
                                  access="ACL доступен; Key A/B подтверждены", method="MIFARE_AUTH"))
        sectors.append(SectorResult(
            proof.number, trailer, tuple(blocks),
            key_a="Успешная аутентификация", key_b="Успешная аутентификация",
            acl=proof.acl, gpb=proof.gpb, conditions=acl_conditions(proof.acl),
            warning="" if len(proof.denied_data_blocks) == len(proof.data_blocks) else
                    "Отдельное чтение выполнено для одного блока; остальные ограничены ACL.",
            key_a_value=proof.key_a, key_b_value=proof.key_b,
            key_a_origin="DPAPI", key_b_origin="DPAPI"))
    magic = result.profile == MAGIC_GEN1A_TEST
    return DiagnosticReport(
        state="COMPLETED", source="ISSUANCE", uid=result.uid, model="MIFARE Classic 1K Magic Gen1a" if magic
        else "MIFARE Classic 1K", manufacturer=result.fingerprint,
        magic_capabilities="Gen 1a" if magic else None, sector_count=16, block_count=64,
        sectors=tuple(sectors), stored_status="ISSUED",
        reason=("Результат выдачи: ключи и ACL проверены на карте; сохранённые блоки "
                "после закрытия ACL физически не читались." if result.preserved_data_blocks else
                "Результат выдачи: ключи, ACL и ограничения доступа проверены на карте."),
        warnings=(("Magic Gen1a допускает аппаратный обход защиты и клонирование.",) if magic else ()))
