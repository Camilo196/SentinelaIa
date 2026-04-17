"""
Sentinela - Feedback de alertas
===============================
Permite marcar alertas como benignas o como ataque real y persistir
esa decision para ajustar el ruido futuro.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

FEEDBACK_FILE = Path("feedback_alertas.json")


def _normalizar(valor) -> str:
    return str(valor or "").strip().lower()


def fingerprint_alerta(alerta: dict) -> str:
    """
    Crea una huella estable por patron de alerta.
    Para capas de host evitamos depender de IPs cambiantes.
    """
    capa = alerta.get("capa", 0)
    partes = [
        f"capa:{capa}",
        f"tipo:{_normalizar(alerta.get('tipo'))}",
    ]

    if capa in (1, 7, 8):
        partes.append(f"ip:{_normalizar(alerta.get('ip'))}")
    else:
        if alerta.get("proceso"):
            partes.append(f"proceso:{_normalizar(alerta.get('proceso'))}")
        if alerta.get("exe"):
            partes.append(f"exe:{Path(str(alerta.get('exe'))).name.lower()}")
        if alerta.get("puerto"):
            partes.append(f"puerto:{alerta.get('puerto')}")
        if alerta.get("servicio"):
            partes.append(f"servicio:{_normalizar(alerta.get('servicio'))}")

    return "|".join(partes)


def _cargar() -> dict:
    if not FEEDBACK_FILE.exists():
        return {"items": {}}
    try:
        return json.loads(FEEDBACK_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"items": {}}


def _guardar(data: dict):
    FEEDBACK_FILE.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def decision_para_alerta(alerta: dict) -> str | None:
    data = _cargar()
    key = fingerprint_alerta(alerta)
    item = data.get("items", {}).get(key, {})
    return item.get("decision")


def registrar_feedback(alerta: dict, decision: str, nota: str = "") -> dict:
    data = _cargar()
    key = fingerprint_alerta(alerta)
    entry = {
        "decision": decision,
        "nota": (nota or "").strip(),
        "actualizado": datetime.now().isoformat(timespec="seconds"),
        "resumen": {
            "capa": alerta.get("capa"),
            "tipo": alerta.get("tipo"),
            "proceso": alerta.get("proceso"),
            "puerto": alerta.get("puerto"),
            "ip": alerta.get("ip"),
        },
    }
    data.setdefault("items", {})[key] = entry
    _guardar(data)
    return {"fingerprint": key, **entry}


def esta_suprimida(alerta: dict) -> bool:
    return decision_para_alerta(alerta) == "benigna"
