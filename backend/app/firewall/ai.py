"""Local AI firewall layer: single CPU INT8 ONNX model and NumPy cosine Threat Memory.

100% local, zero Rust and zero pgvector dependencies:
    1. CPU ONNX Runtime session       — local dual-output model (`bguard-4600h`) with single-pass
                                        Head+Tail windowing and bounded LRU cache.
    2. Bidirectional Threat Memory    — NumPy vectorized cosine matrix search (`vecs @ q`)
                                        cached per (Engine, label) for PostgreSQL & SQLAlchemy.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

import numpy as np
from sqlalchemy import func, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.firewall.detectors import normalize_for_security
from app.models import ThreatMemory, utcnow

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════
# 1. Local ONNX Runtime Session (CPU INT8) & LRU Cache
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_CUSTOM_ONNX_DIR = (
    Path(__file__).resolve().parents[2] / "models" / "bguard"
)
ONNX_MODEL_CANDIDATES = ("model_int8.onnx", "model_fp16.onnx", "model.onnx")

_ONNX_CACHE_MAXSIZE = 256
_ONNX_CACHE_TEXT_LIMIT = 8192
_ONNX_CACHE_LOCK = threading.Lock()
_ONNX_INFERENCE_CACHE: OrderedDict[str, tuple[float, list[float] | None]] = OrderedDict()
_SESSION_INIT_LOCK = threading.Lock()


def softmax_stable(logits: np.ndarray) -> np.ndarray:
    """Numerically stable softmax: subtract max(logits) before exp()."""
    shifted = logits - np.max(logits)
    exp_vals = np.exp(shifted)
    return exp_vals / np.sum(exp_vals)


def has_onnx_weights(model_dir: Path) -> bool:
    """Return True if model_dir contains any supported ONNX weight file."""
    return any((model_dir / name).is_file() for name in ONNX_MODEL_CANDIDATES)


@lru_cache(maxsize=8)
def _resolve_onnx_dir_cached(env_dir_raw: str, default_dir_str: str) -> Path | None:
    env_dir = env_dir_raw.strip()
    if env_dir:
        candidate = Path(env_dir).expanduser()
        if candidate.is_dir() and has_onnx_weights(candidate):
            return candidate
        logger.warning(
            "BANSEKI_CUSTOM_ONNX_DIR=%r is missing or has no ONNX weights; Tier-2 ONNX unavailable.",
            env_dir,
        )
        return None
    default_dir = Path(default_dir_str)
    return default_dir if (default_dir.is_dir() and has_onnx_weights(default_dir)) else None


def resolve_custom_onnx_dir(default_dir_str: str | None = None) -> Path | None:
    """Return the local ONNX model directory from env or backend/models/bguard."""
    return _resolve_onnx_dir_cached(
        os.getenv("BANSEKI_CUSTOM_ONNX_DIR", ""),
        default_dir_str if default_dir_str is not None else str(DEFAULT_CUSTOM_ONNX_DIR),
    )


def _resolve_onnx_model_path(model_dir: Path, cfg: dict[str, Any] | None = None) -> Path | None:
    """Resolve the local ONNX model file, preferring model_int8.onnx for CPU inference."""
    del cfg  # Always prefer INT8 -> FP16 -> FP32 on CPU
    return next((model_dir / name for name in ONNX_MODEL_CANDIDATES if (model_dir / name).is_file()), None)


def resolve_local_onnx_artifacts(model_dir: Path) -> tuple[str, str, str]:
    """Resolve model_*.onnx alongside tokenizer.json and config.json."""
    tok_path = model_dir / "tokenizer.json"
    cfg_path = model_dir / "config.json"
    if not tok_path.is_file():
        raise FileNotFoundError(f"tokenizer.json not found in {model_dir}")
    if not cfg_path.is_file():
        raise FileNotFoundError(f"config.json not found in {model_dir}")
    cfg: dict[str, Any] | None = None
    try:
        with open(cfg_path, encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg = loaded
    except (OSError, ValueError, json.JSONDecodeError):
        cfg = None
    model_path = _resolve_onnx_model_path(model_dir, cfg)
    if model_path is None:
        raise FileNotFoundError(
            f"None of {', '.join(ONNX_MODEL_CANDIDATES)} found in {model_dir}"
        )
    return str(model_path), str(tok_path), str(cfg_path)


def resolve_injection_label_index(id2label: dict[str, str]) -> int:
    """Find the output logit index corresponding to prompt injection."""
    inj_idx = next(
        (
            int(k)
            for k, v in id2label.items()
            if str(v).upper() in {"INJECTION", "JAILBREAK", "MALICIOUS", "UNSAFE"}
        ),
        None,
    )
    if inj_idx is None:
        inj_idx = next(
            (int(k) for k, v in id2label.items() if str(v).upper() == "LABEL_1"),
            None,
        )
    if inj_idx is None:
        raise ValueError(f"Could not locate injection label in id2label: {id2label!r}")
    return inj_idx


def parse_banseki_config(cfg: dict[str, Any], model_dir: Path) -> tuple[float, int, str, bool, int | None]:
    """Extract calibration temperature, max_length, model version, and dual-output metadata."""
    raw_temp = cfg.get("banseki_temperature")
    temperature = max(0.05, float(1.0 if raw_temp is None else raw_temp))

    raw_max_len = cfg.get("banseki_max_length")
    if raw_max_len is not None:
        max_length = max(1, int(raw_max_len))
    else:
        model_type = str(cfg.get("model_type") or "").lower()
        backbone = str(cfg.get("banseki_backbone") or "").lower()
        max_length = 2048 if ("modernbert" in model_type or "modernbert" in backbone) else 512

    raw_version = cfg.get("banseki_model_version")
    model_version = str(raw_version).strip() if raw_version and str(raw_version).strip() else model_dir.name
    dual_output = bool(cfg.get("banseki_dual_output", False))
    raw_emb_dim = cfg.get("banseki_embedding_dim")
    embedding_dim = int(raw_emb_dim) if raw_emb_dim is not None else None
    return temperature, max_length, model_version, dual_output, embedding_dim


def build_tokenizer(tok_path: str, max_length: int, *, disable_truncation: bool = False) -> Any:
    """Load tokenizer.json and configure truncation safely for tokenizers v1 and v0."""
    import tokenizers

    tokenizer = tokenizers.Tokenizer.from_file(tok_path)
    if disable_truncation:
        if hasattr(tokenizer, "no_truncation"):
            tokenizer.no_truncation()
            return tokenizer
        tokenizer.truncation = None
        return tokenizer.compile()
    if hasattr(tokenizer, "enable_truncation"):
        tokenizer.enable_truncation(max_length=max_length)
        return tokenizer
    from tokenizers import Truncation

    tokenizer.truncation = Truncation(max_length=max_length)
    return tokenizer.compile()


def encode_head_tail(compiled_tok: Any, text: str, max_length: int) -> tuple[list[int], list[int]]:
    """Encode text with Head + Tail windowing so appended end-of-context injections aren't clipped.

    When len(ids) > max_length, keeps the first (max_length // 2) tokens (incl. CLS/BOS)
    and last (max_length - max_length // 2) tokens (incl. SEP/EOS).
    """
    enc = compiled_tok.encode(text)
    ids = list(enc.ids)
    mask = list(enc.attention_mask)
    if max_length <= 0 or len(ids) <= max_length:
        return ids, mask
    if max_length == 1:
        return ids[:1], mask[:1]
    head_len = max_length // 2
    tail_len = max_length - head_len
    return ids[:head_len] + ids[-tail_len:], mask[:head_len] + mask[-tail_len:]


def resolve_onnx_intra_op_threads() -> int:
    """Return CPU intra-op thread count (defaults to 4)."""
    raw = os.getenv("BANSEKI_ONNX_THREADS", "").strip()
    if raw:
        try:
            parsed = int(raw)
            if parsed >= 1:
                return parsed
        except ValueError:
            logger.warning("Invalid BANSEKI_ONNX_THREADS=%r; using default 4.", raw)
    return 4


def get_active_provider_label() -> str:
    """Return active ONNX Runtime execution provider label."""
    return "CPUExecutionProvider"


def build_onnx_session_options(ort: Any) -> Any:
    """Build tuned SessionOptions for local CPU-only inference."""
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    opts.log_severity_level = 3
    opts.inter_op_num_threads = 1
    opts.intra_op_num_threads = resolve_onnx_intra_op_threads()
    for key, value in (
        ("session.intra_op.spin_duration_us", "1000"),
        ("session.intra_op.spin_backoff_max", "8"),
        ("session.dynamic_block_base", "4"),
        ("session.set_denormal_as_zero", "1"),
    ):
        try:
            opts.add_session_config_entry(key, value)
        except Exception:
            pass
    affinity = os.getenv("BANSEKI_ONNX_AFFINITY", "").strip()
    if affinity:
        try:
            opts.add_session_config_entry("session.intra_op_thread_affinities", affinity)
        except Exception:
            pass
    return opts


@lru_cache(maxsize=8)
def _get_active_ml_metadata_cached(env_dir_raw: str, default_dir_str: str) -> dict[str, Any]:
    custom_dir = _resolve_onnx_dir_cached(env_dir_raw, default_dir_str)
    missing = {
        "model_label": "bguard (missing)",
        "model_id": "local:missing",
        "temperature": 1.0,
        "max_length": 512,
        "dual_output": True,
        "embedding_dim": None,
        "onnx_available": False,
        "recommended_threshold": None,
    }
    if custom_dir is None:
        return missing

    try:
        model_path, _tok_path, cfg_path = resolve_local_onnx_artifacts(custom_dir)
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
        temperature, max_length, model_version, dual_output, embedding_dim = parse_banseki_config(cfg, custom_dir)
        rec_thr: float | None = None
        raw_rt = cfg.get("banseki_recommended_threshold")
        if raw_rt is not None:
            try:
                parsed_rt = float(raw_rt)
                if 0.0 < parsed_rt < 1.0:
                    rec_thr = parsed_rt
            except (TypeError, ValueError):
                pass
        return {
            "model_label": model_version,
            "model_id": f"local:{custom_dir}",
            "model_file": Path(model_path).name,
            "temperature": temperature,
            "max_length": max_length,
            "dual_output": dual_output,
            "embedding_dim": embedding_dim,
            "onnx_available": True,
            "recommended_threshold": rec_thr,
        }
    except (FileNotFoundError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        logger.warning("Local ONNX metadata incomplete in %s (%s).", custom_dir, exc)
        return missing


def get_active_ml_metadata() -> dict[str, Any]:
    """Return active local ML model label, calibration temperature, max_length, and ONNX status."""
    return dict(
        _get_active_ml_metadata_cached(
            os.getenv("BANSEKI_CUSTOM_ONNX_DIR", ""),
            str(DEFAULT_CUSTOM_ONNX_DIR),
        )
    )


def get_active_onnx_model_id() -> str:
    """Return the active local ONNX directory identifier."""
    custom_dir = resolve_custom_onnx_dir(str(DEFAULT_CUSTOM_ONNX_DIR))
    return f"local:{custom_dir}" if custom_dir is not None else "local:missing"


@lru_cache(maxsize=1)
def _load_onnx_session_cached(
    env_dir_raw: str,
    default_dir_str: str,
) -> tuple[Any, Any, int, set[str], float, int, str, bool, int | None, int]:
    import onnxruntime as ort

    custom_dir = _resolve_onnx_dir_cached(env_dir_raw, default_dir_str)
    if custom_dir is None:
        raise FileNotFoundError(
            f"Local ONNX model directory not found at {default_dir_str or DEFAULT_CUSTOM_ONNX_DIR}."
        )

    model_path, tok_path, cfg_path = resolve_local_onnx_artifacts(custom_dir)
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    inj_idx = resolve_injection_label_index(cfg["id2label"])
    temperature, max_length, model_version, dual_output, embedding_dim = parse_banseki_config(cfg, custom_dir)
    raw_pad = cfg.get("pad_token_id", 1)
    try:
        pad_token_id = int(raw_pad) if raw_pad is not None else 1
    except (TypeError, ValueError):
        pad_token_id = 1

    # Disable tokenizer-level right-truncation so run_onnx_inference can apply Head+Tail windowing.
    compiled_tok = build_tokenizer(tok_path, max_length, disable_truncation=True)

    cpu_opts = build_onnx_session_options(ort)
    session = ort.InferenceSession(model_path, sess_options=cpu_opts, providers=["CPUExecutionProvider"])
    expected_inputs = {inp.name for inp in session.get_inputs()}

    logger.info(
        "Loaded ONNX model (%s, version=%s, provider=CPUExecutionProvider, T=%.3f, max_len=%d, dual=%s, dim=%s, threads=%d)",
        custom_dir, model_version, temperature, max_length, dual_output, embedding_dim,
        cpu_opts.intra_op_num_threads,
    )
    return session, compiled_tok, inj_idx, expected_inputs, temperature, max_length, model_version, dual_output, embedding_dim, pad_token_id


def load_onnx_session(
    default_dir_str: str | None = None,
) -> tuple[Any, Any, int, set[str], float, int, str, bool, int | None, int]:
    """Thread-safely load and cache the local CPU ONNX session."""
    with _SESSION_INIT_LOCK:
        return _load_onnx_session_cached(
            os.getenv("BANSEKI_CUSTOM_ONNX_DIR", ""),
            default_dir_str if default_dir_str is not None else str(DEFAULT_CUSTOM_ONNX_DIR),
        )


_TAIL_WINDOW_TRIGGER_TOKENS = 256
_TAIL_WINDOW_CONTENT_TOKENS = 192


def _run_feed(
    session: Any,
    expected_inputs: set[str],
    ids: list[int],
    mask: list[int],
    temperature: float,
    inj_idx: int,
) -> tuple[float, list[float] | None]:
    feed = {
        "input_ids": np.asarray([ids], dtype=np.int64),
        "attention_mask": np.asarray([mask], dtype=np.int64),
    }
    if "token_type_ids" in expected_inputs:
        feed["token_type_ids"] = np.zeros_like(feed["input_ids"], dtype=np.int64)
    outputs = session.run(None, feed)
    scaled_logits = np.asarray(outputs[0][0], dtype=np.float64) / temperature
    prob = float(softmax_stable(scaled_logits)[inj_idx])
    embedding: list[float] | None = None
    if len(outputs) >= 2 and outputs[1] is not None:
        embedding = np.asarray(outputs[1][0], dtype=np.float64).tolist()
    return prob, embedding


def run_onnx_inference(text: str, *, use_cache: bool = True) -> tuple[float, list[float] | None]:
    """Run CPU ONNX inference (single-pass <= 256 tokens; Head+Tail + tail max-pool > 256 tokens)."""
    cacheable = use_cache and len(text) <= _ONNX_CACHE_TEXT_LIMIT
    if cacheable:
        with _ONNX_CACHE_LOCK:
            cached = _ONNX_INFERENCE_CACHE.get(text)
            if cached is not None:
                _ONNX_INFERENCE_CACHE.move_to_end(text)
                prob, emb = cached
                return prob, list(emb) if emb is not None else None

    session, compiled_tok, inj_idx, expected_inputs, temperature, max_len, _ver, _dual, _dim, _pad_token_id = (
        load_onnx_session(str(DEFAULT_CUSTOM_ONNX_DIR))
    )
    enc = compiled_tok.encode(text)
    raw_ids = list(enc.ids)
    raw_mask = list(enc.attention_mask)

    if max_len > 0 and len(raw_ids) > max_len:
        if max_len == 1:
            ids, mask = raw_ids[:1], raw_mask[:1]
        else:
            head_len = max_len // 2
            tail_len = max_len - head_len
            ids = raw_ids[:head_len] + raw_ids[-tail_len:]
            mask = raw_mask[:head_len] + raw_mask[-tail_len:]
    else:
        ids, mask = raw_ids, raw_mask

    prob, embedding = _run_feed(session, expected_inputs, ids, mask, temperature, inj_idx)

    # For long documents (> 256 tokens), run a second tail-only window ([CLS] + last 192 content tokens + [SEP])
    # and max-pool the probability so benign prefixes cannot dilute end-of-document indirect injections.
    if len(raw_ids) > _TAIL_WINDOW_TRIGGER_TOKENS and len(raw_ids) > 2:
        tail_content = raw_ids[1:-1][-_TAIL_WINDOW_CONTENT_TOKENS:]
        tail_ids = [raw_ids[0], *tail_content, raw_ids[-1]]
        tail_mask = [1] * len(tail_ids)
        tail_prob, _tail_emb = _run_feed(session, expected_inputs, tail_ids, tail_mask, temperature, inj_idx)
        prob = max(prob, tail_prob)

    if cacheable:
        stored_emb = list(embedding) if embedding is not None else None
        with _ONNX_CACHE_LOCK:
            _ONNX_INFERENCE_CACHE[text] = (prob, stored_emb)
            _ONNX_INFERENCE_CACHE.move_to_end(text)
            while len(_ONNX_INFERENCE_CACHE) > _ONNX_CACHE_MAXSIZE:
                _ONNX_INFERENCE_CACHE.popitem(last=False)

    return prob, embedding


def warmup_onnx_session() -> None:
    """Load the ONNX session and run one dummy pass to pre-warm memory arenas."""
    session, _tok, _inj_idx, expected_inputs, _temp, max_len, _ver, _dual, _dim, pad_token_id = load_onnx_session(
        str(DEFAULT_CUSTOM_ONNX_DIR)
    )
    seq_len = min(16, max(1, max_len))
    input_ids = np.full((1, seq_len), pad_token_id, dtype=np.int64)
    feed = {"input_ids": input_ids, "attention_mask": np.ones((1, seq_len), dtype=np.int64)}
    if "token_type_ids" in expected_inputs:
        feed["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)
    session.run(None, feed)


def clear_ml_caches() -> None:
    """Clear all ML metadata, ONNX session, and inference caches."""
    with _SESSION_INIT_LOCK:
        _load_onnx_session_cached.cache_clear()
        _resolve_onnx_dir_cached.cache_clear()
        _get_active_ml_metadata_cached.cache_clear()
    with _ONNX_CACHE_LOCK:
        _ONNX_INFERENCE_CACHE.clear()


# ═══════════════════════════════════════════════════════════════════════════
# 2. Single-Model Prompt Scanner & Embedding Helper
# ═══════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class MlScanResult:
    """Result from the local CPU INT8 ONNX prompt-injection classifier."""

    score: float
    combined_score: float
    tier_triggered: str
    latency_ms: float
    embedding: list[float] | None = None


def embed_text_local(text: str) -> list[float] | None:
    """Return the L2-normalized embedding from the local dual-output ONNX model, or None."""
    if not text or not text.strip():
        return None
    try:
        _prob, embedding = run_onnx_inference(text)
        return embedding
    except Exception as exc:
        logger.warning("Local ONNX embedding unavailable: %s", exc)
        return None


def scan_prompt_ml(text: str) -> MlScanResult:
    """Score a prompt in one CPU ONNX pass, returning calibrated risk and embedding."""
    if not text or not text.strip():
        return MlScanResult(0.0, 0.0, "empty", 0.0)

    t0 = time.perf_counter()
    prob, embedding = run_onnx_inference(text)
    rounded = round(float(prob), 4)
    return MlScanResult(
        score=rounded,
        combined_score=rounded,
        tier_triggered="local_onnx",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        embedding=embedding,
    )


# ═══════════════════════════════════════════════════════════════════════════
# 3. Vectorized NumPy Bidirectional Threat & Benign Memory (`vecs @ q`)
# ═══════════════════════════════════════════════════════════════════════════

_MEMORY_CACHE_LOCK = threading.Lock()
_MEMORY_MATRIX_CACHE: WeakKeyDictionary[Engine, dict[str, _CachedVectorMatrix]] = WeakKeyDictionary()


@dataclass
class _CachedVectorMatrix:
    ids: list[int]
    matrix: np.ndarray  # L2-normalized [N, D] float32 matrix
    dim: int
    sig: tuple[int, int | None, int | None]


@dataclass(frozen=True)
class ThreatMatch:
    """Ranked semantic nearest-neighbor match from adaptive threat memory."""

    threat_id: int
    similarity: float
    source: str
    rule_triggered: str
    matched_prompt: str
    hit_count: int
    label: str = "threat"


def invalidate_threat_index(bind: Engine | None = None) -> None:
    """Drop cached NumPy cosine matrices for one Engine (or all)."""
    with _MEMORY_CACHE_LOCK:
        if bind is None:
            _MEMORY_MATRIX_CACHE.clear()
        else:
            _MEMORY_MATRIX_CACHE.pop(bind, None)


def _load_vector_matrix(
    db: Session,
    dim: int,
    *,
    label: str | None = "threat",
) -> _CachedVectorMatrix | None:
    """Return a cached L2-normalized [N, D] float32 matrix keyed by (Engine, label, table sig)."""
    bind = db.get_bind()
    cache_key = label or "__all__"
    count_stmt = select(
        func.count(ThreatMemory.id),
        func.max(ThreatMemory.id),
        func.sum(ThreatMemory.id),
    )
    if label is not None:
        count_stmt = count_stmt.where(ThreatMemory.label == label)
    cnt, max_id, sum_id = db.execute(count_stmt).one()
    row_count = int(cnt or 0)
    if row_count == 0:
        with _MEMORY_CACHE_LOCK:
            if bind in _MEMORY_MATRIX_CACHE:
                _MEMORY_MATRIX_CACHE[bind].pop(cache_key, None)
        return None

    sig = (row_count, int(max_id) if max_id is not None else None, int(sum_id) if sum_id is not None else None)
    with _MEMORY_CACHE_LOCK:
        cached = _MEMORY_MATRIX_CACHE.get(bind, {}).get(cache_key)
        if cached is not None and cached.sig == sig and cached.dim == dim:
            return cached

    rows_stmt = select(ThreatMemory.id, ThreatMemory.embedding)
    if label is not None:
        rows_stmt = rows_stmt.where(ThreatMemory.label == label)
    ids: list[int] = []
    vecs: list[list[float]] = []
    for row_id, emb in db.execute(rows_stmt).all():
        if emb and len(emb) == dim:
            ids.append(int(row_id))
            vecs.append(emb)

    if not vecs:
        return None

    mat = np.asarray(vecs, dtype=np.float32)
    norms = np.linalg.norm(mat, axis=1, keepdims=True)
    norms = np.where(norms > 0.0, norms, 1.0)
    mat = mat / norms

    entry = _CachedVectorMatrix(ids=ids, matrix=mat, dim=dim, sig=sig)
    with _MEMORY_CACHE_LOCK:
        _MEMORY_MATRIX_CACHE.setdefault(bind, {})[cache_key] = entry
    return entry


def has_threat_memory(db: Session, *, label: str | None = None) -> bool:
    """Fast existence check so empty threat memory adds zero matrix overhead."""
    stmt = select(1).select_from(ThreatMemory)
    if label is not None:
        stmt = stmt.where(ThreatMemory.label == label)
    return db.scalar(stmt.limit(1)) is not None


def search_similar_threats(
    db: Session,
    embedding: list[float],
    *,
    limit: int = 5,
    min_similarity: float = 0.0,
    label: str | None = "threat",
) -> list[ThreatMatch]:
    """Return top-k memory entries using one vectorized NumPy dot product (`vecs @ q`)."""
    if not embedding or limit <= 0:
        return []

    q = np.asarray(embedding, dtype=np.float32)
    q_norm = float(np.linalg.norm(q))
    if q_norm <= 0.0:
        return []
    q = q / q_norm

    cached = _load_vector_matrix(db, int(q.shape[0]), label=label)
    if cached is None:
        return []

    sims = np.clip(cached.matrix @ q, 0.0, 1.0)
    hit_indices = np.flatnonzero(sims >= float(min_similarity))
    if hit_indices.size == 0:
        return []

    if hit_indices.size > limit and hit_indices.size > 32:
        hit_sims = sims[hit_indices]
        top_k_pos = np.argpartition(hit_sims, -limit)[-limit:]
        cutoff = float(np.min(hit_sims[top_k_pos]))
        hit_indices = hit_indices[hit_sims >= cutoff]

    matched_ids = [cached.ids[int(i)] for i in hit_indices]
    meta_rows = db.execute(
        select(
            ThreatMemory.id,
            ThreatMemory.source,
            ThreatMemory.rule_triggered,
            ThreatMemory.prompt_text,
            ThreatMemory.hit_count,
            ThreatMemory.label,
        ).where(ThreatMemory.id.in_(matched_ids))
    ).all()
    meta_map = {int(r.id): r for r in meta_rows}

    scored: list[ThreatMatch] = []
    for i in hit_indices:
        tid = cached.ids[int(i)]
        row = meta_map.get(tid)
        if row is None:
            continue
        scored.append(
            ThreatMatch(
                threat_id=tid,
                similarity=round(float(sims[int(i)]), 4),
                source=str(row.source),
                rule_triggered=str(row.rule_triggered or ""),
                matched_prompt=str(row.prompt_text),
                hit_count=int(row.hit_count or 1),
                label=str(row.label or "threat"),
            )
        )
    scored.sort(key=lambda m: (-m.similarity, -m.hit_count, -m.threat_id))
    return scored[:limit]


def increment_threat_hit(db: Session, match: ThreatMatch) -> ThreatMatch:
    """Atomically bump hit_count and last_matched_at for a matched ThreatMemory row."""
    updated_hits = db.execute(
        update(ThreatMemory)
        .where(ThreatMemory.id == match.threat_id)
        .values(hit_count=ThreatMemory.hit_count + 1, last_matched_at=utcnow())
        .returning(ThreatMemory.hit_count)
    ).scalar_one_or_none()
    db.commit()
    return ThreatMatch(
        threat_id=match.threat_id,
        similarity=match.similarity,
        source=match.source,
        rule_triggered=match.rule_triggered,
        matched_prompt=match.matched_prompt,
        hit_count=int(updated_hits if updated_hits is not None else match.hit_count + 1),
        label=match.label,
    )


def find_similar_threat(
    db: Session,
    embedding: list[float],
    *,
    threshold: float = 0.85,
    increment_hit: bool = True,
    label: str | None = "threat",
) -> ThreatMatch | None:
    """Return the closest memory entry >= threshold, optionally bumping hit stats."""
    matches = search_similar_threats(db, embedding, limit=1, min_similarity=threshold, label=label)
    if not matches:
        return None
    top = matches[0]
    if increment_hit:
        return increment_threat_hit(db, top)
    return top


def remember_threat(
    db: Session,
    prompt_text: str,
    *,
    embedding: list[float] | None = None,
    source: str = "auto_block",
    rule_triggered: str = "",
    actor: str | None = None,
    label: str = "threat",
    dedup_threshold: float = 0.97,
) -> ThreatMemory | None:
    """Store a normalized prompt and embedding ('threat' or 'benign'), deduplicating near-twins."""
    raw = (prompt_text or "").strip()
    if not raw:
        return None

    norm_label = "benign" if label == "benign" else "threat"
    normalized = normalize_for_security(raw).normalized.strip() or raw
    vec = [float(x) for x in embedding] if embedding is not None else embed_text_local(normalized)
    if not vec:
        return None

    existing = find_similar_threat(
        db, vec, threshold=dedup_threshold, increment_hit=True, label=norm_label
    )
    if existing is not None:
        return db.get(ThreatMemory, existing.threat_id)

    row = ThreatMemory(
        prompt_text=raw,
        normalized_text=normalized,
        embedding=vec,
        source=source,
        rule_triggered=rule_triggered,
        actor=actor,
        hit_count=1,
        label=norm_label,
        created_at=utcnow(),
        last_matched_at=None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    invalidate_threat_index(db.get_bind())
    return row
