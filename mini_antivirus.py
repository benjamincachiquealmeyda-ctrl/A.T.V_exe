import argparse
import hashlib
import json
import os
import re
import shutil
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Tuple

MAX_READ_BYTES = 2_000_000
DB_FILE = "signatures.json"

EXTENSION_RISK = {
    ".exe": 35,
    ".bat": 45,
    ".cmd": 45,
    ".ps1": 45,
    ".vbs": 45,
    ".js": 35,
    ".jar": 30,
    ".scr": 40,
    ".pif": 40,
    ".com": 40,
}

SUSPICIOUS_PATTERNS = [
    rb"powershell\s+-enc",
    rb"from\s+base64\s+import",
    rb"eval\(",
    rb"exec\(",
    rb"subprocess\.",
    rb"os\.system\(",
    rb"createobject\(\"wscript\.shell",
]

FILE_ATTRIBUTE_OFFLINE = 0x1000


@dataclass
class Finding:
    file: str
    score: int
    reasons: List[str]
    sha256: str


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_db(db_path: Path) -> Dict[str, List[str]]:
    if not db_path.exists():
        return {"sha256": []}
    try:
        data = json.loads(db_path.read_text(encoding="utf-8"))
        if "sha256" not in data or not isinstance(data["sha256"], list):
            return {"sha256": []}
        return data
    except Exception:
        return {"sha256": []}


def save_db(db_path: Path, data: Dict[str, List[str]]) -> None:
    db_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def score_file(path: Path, signatures: set) -> Tuple[int, List[str], str]:
    reasons: List[str] = []
    score = 0

    ext = path.suffix.lower()
    ext_score = EXTENSION_RISK.get(ext, 0)
    if ext_score > 0:
        score += ext_score
        reasons.append(f"Extension sospechosa: {ext} (+{ext_score})")

    # Evita forzar descargas de OneDrive u otros archivos solo en la nube.
    try:
        attrs = getattr(path.stat(), "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_OFFLINE:
            reasons.append("Archivo en nube (offline): no se analiza contenido para evitar descarga")
            return score, reasons, ""
    except Exception:
        pass

    file_hash = ""
    try:
        file_hash = sha256_file(path)
        if file_hash in signatures:
            score += 100
            reasons.append("Hash coincide con firma conocida")
    except Exception as e:
        reasons.append(f"No se pudo calcular hash: {e}")

    try:
        with path.open("rb") as f:
            data = f.read(MAX_READ_BYTES)
        for pat in SUSPICIOUS_PATTERNS:
            if re.search(pat, data, flags=re.IGNORECASE):
                score += 20
                reasons.append(f"Patron sospechoso detectado: {pat.decode('utf-8', 'ignore')}")
    except Exception as e:
        reasons.append(f"No se pudo analizar contenido: {e}")

    return score, reasons, file_hash


def quarantine_file(path: Path, quarantine_dir: Path) -> Path:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    target = quarantine_dir / (path.name + ".quarantine")
    i = 1
    while target.exists():
        target = quarantine_dir / f"{path.name}.{i}.quarantine"
        i += 1
    shutil.move(str(path), str(target))
    return target


def scan(root: Path, db_path: Path, quarantine_dir: Path, threshold: int, do_quarantine: bool) -> List[Finding]:
    db = load_db(db_path)
    signatures = set(h.lower() for h in db.get("sha256", []))

    findings: List[Finding] = []
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            score, reasons, file_hash = score_file(p, signatures)
            if score >= threshold:
                findings.append(Finding(file=str(p), score=score, reasons=reasons, sha256=file_hash))

    findings.sort(key=lambda x: x.score, reverse=True)

    if do_quarantine:
        for f in findings:
            try:
                new_path = quarantine_file(Path(f.file), quarantine_dir)
                f.reasons.append(f"Movido a cuarentena: {new_path}")
            except Exception as e:
                f.reasons.append(f"Error al mover a cuarentena: {e}")

    return findings


def cmd_scan(args):
    root = Path(args.path).resolve()
    db_path = Path(args.db).resolve()
    quarantine_dir = Path(args.quarantine_dir).resolve()

    if not root.exists() or not root.is_dir():
        print(f"Ruta invalida: {root}")
        return 1

    findings = scan(
        root=root,
        db_path=db_path,
        quarantine_dir=quarantine_dir,
        threshold=args.threshold,
        do_quarantine=args.quarantine,
    )

    print(f"Escaneo terminado en: {root}")
    print(f"Archivos sospechosos: {len(findings)}")
    if findings:
        print("PELIGRO DETECTADO")
    else:
        print("Sin peligro detectado")

    report = {
        "root": str(root),
        "threshold": args.threshold,
        "quarantine": args.quarantine,
        "findings": [asdict(f) for f in findings],
    }

    report_path = Path(args.report).resolve()
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Reporte: {report_path}")

    by_folder = Counter(str(Path(f.file).parent) for f in findings)
    if by_folder:
        print("\nCarpetas con archivos sospechosos:")
        for folder, qty in by_folder.most_common():
            print(f"- {folder}: {qty}")

    for f in findings[:20]:
        print("-" * 60)
        print(f"Archivo: {f.file}")
        print(f"Score : {f.score}")
        print(f"SHA256: {f.sha256}")
        for r in f.reasons:
            print(f"  * {r}")

    return 0


def cmd_add_signature(args):
    db_path = Path(args.db).resolve()
    db = load_db(db_path)
    sig = args.sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        print("SHA256 invalido. Debe tener 64 caracteres hexadecimales.")
        return 1

    hashes = set(h.lower() for h in db.get("sha256", []))
    if sig in hashes:
        print("La firma ya existe.")
        return 0

    hashes.add(sig)
    db["sha256"] = sorted(hashes)
    save_db(db_path, db)
    print(f"Firma agregada en {db_path}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(description="Mini Antivirus (educativo)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Escanear carpeta")
    s.add_argument("path", help="Carpeta a escanear")
    s.add_argument("--db", default=DB_FILE, help="Archivo de firmas JSON")
    s.add_argument("--report", default="scan_report.json", help="Reporte JSON de salida")
    s.add_argument("--threshold", type=int, default=40, help="Puntaje minimo para marcar archivo")
    s.add_argument("--quarantine", action="store_true", help="Mover sospechosos a cuarentena")
    s.add_argument("--quarantine-dir", default="quarantine", help="Carpeta de cuarentena")
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("add-signature", help="Agregar hash SHA256 a la base")
    a.add_argument("sha256", help="Hash SHA256 a bloquear")
    a.add_argument("--db", default=DB_FILE, help="Archivo de firmas JSON")
    a.set_defaults(func=cmd_add_signature)

    return 


def main():
    parser = build_parser()
    args = parser.parse_args()
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()

