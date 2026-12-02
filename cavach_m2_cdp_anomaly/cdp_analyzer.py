from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import cv2
import numpy as np


_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_-]")


@dataclass
class CdpTemplate:
    template_id: str
    seed: int
    size: int
    created_at: float
    pattern_gray: np.ndarray
    fingerprint_sha256: str
    reference_sharpness: float
    reference_noise: float
    metadata: Dict[str, Any] = field(default_factory=dict)


class SimulatedCdpEngine:
    """
    Level A Simulated Copy-Detection Pattern (CDP) engine.

    Generates deterministic/seeded micro-texture reference patterns, stores
    originals safely, creates realistic simulated copy/reproduction degradations
    (blur, JPEG recompression, halftone/noise, resampling), and computes
    multi-metric similarity & degradation scores with quality gating.
    """

    def __init__(
        self,
        store_path: str = "./cdp_store",
        default_size: int = 256,
        similarity_pass_threshold: float = 0.62,
        similarity_suspect_threshold: float = 0.42,
        min_brightness: float = 35.0,
        max_brightness: float = 242.0,
        min_sharpness_for_quality: float = 18.0,
    ) -> None:
        self.store_dir = Path(store_path)
        self.patterns_dir = self.store_dir / "patterns"
        self.index_file = self.store_dir / "templates_index.json"
        self.patterns_dir.mkdir(parents=True, exist_ok=True)

        self.default_size = default_size
        self.similarity_pass_threshold = similarity_pass_threshold
        self.similarity_suspect_threshold = similarity_suspect_threshold
        self.min_brightness = min_brightness
        self.max_brightness = max_brightness
        self.min_sharpness_for_quality = min_sharpness_for_quality

        self.templates: Dict[str, CdpTemplate] = {}
        self._load_persisted_templates()

    @staticmethod
    def sanitize_template_id(raw_id: str) -> str:
        cleaned = _SAFE_ID_RE.sub("_", str(raw_id).strip())
        cleaned = cleaned.strip("_-")
        if not cleaned:
            raise ValueError("Invalid template_id: must contain alphanumeric characters.")
        return cleaned[:64]

    def _load_persisted_templates(self) -> None:
        if not self.index_file.exists():
            return
        try:
            raw = json.loads(self.index_file.read_text(encoding="utf-8"))
            for tid, info in raw.items():
                safe_tid = self.sanitize_template_id(tid)
                img_path = self.patterns_dir / f"{safe_tid}.png"
                if img_path.exists():
                    gray = cv2.imread(str(img_path), cv2.IMREAD_GRAYSCALE)
                    if gray is not None:
                        self.templates[safe_tid] = CdpTemplate(
                            template_id=safe_tid,
                            seed=int(info["seed"]),
                            size=int(info["size"]),
                            created_at=float(info["created_at"]),
                            pattern_gray=gray,
                            fingerprint_sha256=str(info["fingerprint_sha256"]),
                            reference_sharpness=float(info["reference_sharpness"]),
                            reference_noise=float(info["reference_noise"]),
                            metadata=dict(info.get("metadata", {})),
                        )
        except Exception as exc:
            print(f"[CDP WARN] Failed loading persisted templates: {exc}")

    def _save_persisted_templates(self) -> None:
        payload: Dict[str, Any] = {}
        for tid, tpl in self.templates.items():
            safe_tid = self.sanitize_template_id(tid)
            out_img = self.patterns_dir / f"{safe_tid}.png"
            cv2.imwrite(str(out_img), tpl.pattern_gray)
            payload[safe_tid] = {
                "template_id": safe_tid,
                "seed": tpl.seed,
                "size": tpl.size,
                "created_at": tpl.created_at,
                "fingerprint_sha256": tpl.fingerprint_sha256,
                "reference_sharpness": tpl.reference_sharpness,
                "reference_noise": tpl.reference_noise,
                "metadata": tpl.metadata,
            }
        self.index_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @staticmethod
    def _derive_seed(seed_input: Optional[str | int]) -> int:
        if seed_input is None:
            return int.from_bytes(os.urandom(4), "big")
        if isinstance(seed_input, int):
            return abs(seed_input) % (2**31 - 1)
        digest = hashlib.sha256(str(seed_input).encode("utf-8")).hexdigest()
        return int(digest[:8], 16)

    @staticmethod
    def _compute_sharpness(gray: np.ndarray) -> float:
        lap = cv2.Laplacian(gray.astype(np.float32), cv2.CV_32F, ksize=3)
        return float(np.var(lap))

    @staticmethod
    def _compute_noise_residual(gray: np.ndarray) -> float:
        f = gray.astype(np.float32)
        smooth = cv2.GaussianBlur(f, (5, 5), sigmaX=1.2)
        residual = f - smooth
        return float(np.std(residual))

    def generate_pattern(
        self,
        template_id: Optional[str] = None,
        seed_input: Optional[str | int] = None,
        size: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        persist: bool = True,
        include_base64: bool = True,
    ) -> Dict[str, Any]:
        img_size = int(size or self.default_size)
        img_size = max(128, min(1024, img_size))
        seed = self._derive_seed(seed_input if seed_input is not None else template_id)
        rng = np.random.default_rng(seed)

        tid = self.sanitize_template_id(template_id) if template_id else f"CDP-{seed:08X}"

        micro_dots = rng.choice([0.0, 255.0], size=(img_size, img_size), p=[0.5, 0.5]).astype(np.float32)

        yy, xx = np.mgrid[0:img_size, 0:img_size].astype(np.float32)
        carrier_x = 0.5 + 0.5 * np.cos(2.0 * np.pi * xx / 4.0)
        carrier_y = 0.5 + 0.5 * np.cos(2.0 * np.pi * yy / 4.0)
        micro_grid = (carrier_x * carrier_y * 255.0).astype(np.float32)

        combined = 0.70 * micro_dots + 0.30 * micro_grid

        border = 10
        pattern = combined.copy()
        pattern[:border, :] = 20.0
        pattern[-border:, :] = 20.0
        pattern[:, :border] = 20.0
        pattern[:, -border:] = 20.0

        m = 18
        corners = [
            (border, border),
            (border, img_size - border - m),
            (img_size - border - m, border),
            (img_size - border - m, img_size - border - m),
        ]
        for cy, cx in corners:
            pattern[cy : cy + m, cx : cx + m] = 245.0
            pattern[cy + 5 : cy + m - 5, cx + 5 : cx + m - 5] = 25.0

        gray = np.clip(pattern, 0, 255).astype(np.uint8)
        fingerprint = hashlib.sha256(gray.tobytes()).hexdigest()
        ref_sharp = self._compute_sharpness(gray)
        ref_noise = self._compute_noise_residual(gray)

        tpl = CdpTemplate(
            template_id=tid,
            seed=seed,
            size=img_size,
            created_at=time.time(),
            pattern_gray=gray,
            fingerprint_sha256=fingerprint,
            reference_sharpness=ref_sharp,
            reference_noise=ref_noise,
            metadata=metadata or {},
        )
        self.templates[tid] = tpl
        if persist:
            self._save_persisted_templates()

        result: Dict[str, Any] = {
            "template_id": tid,
            "seed": seed,
            "size": img_size,
            "fingerprint_sha256": fingerprint,
            "reference_sharpness": round(ref_sharp, 3),
            "reference_noise": round(ref_noise, 3),
            "metadata": tpl.metadata,
        }
        if include_base64:
            _, png_buf = cv2.imencode(".png", gray)
            result["pattern_png_base64"] = base64.b64encode(png_buf.tobytes()).decode("ascii")

        return result

    def simulate_copy_transformation(
        self,
        template_id: str,
        profile: str = "photocopy_reprint",
        custom_params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[np.ndarray, Dict[str, Any]]:
        safe_tid = self.sanitize_template_id(template_id)
        if safe_tid not in self.templates:
            raise KeyError(f"Unknown template_id: {safe_tid}")

        orig = self.templates[safe_tid].pattern_gray.astype(np.float32)
        h, w = orig.shape
        params = dict(custom_params or {})
        rng = np.random.default_rng(self._derive_seed(f"{safe_tid}:{profile}:{json.dumps(params, sort_keys=True)}"))

        applied_steps: List[str] = []
        img = orig.copy()

        if profile == "clean_scan":
            ksize = int(params.get("blur_ksize", 3))
            if ksize % 2 == 0:
                ksize += 1
            img = cv2.GaussianBlur(img, (ksize, ksize), sigmaX=float(params.get("sigma", 0.5)))
            noise = rng.normal(0.0, float(params.get("noise_std", 3.0)), size=img.shape).astype(np.float32)
            img = img + noise
            jpeg_quality = int(params.get("jpeg_quality", 90))
            applied_steps.append(f"light_blur(k={ksize}),mild_noise,jpeg(q={jpeg_quality})")

        elif profile == "low_res_reprint":
            scale = float(params.get("scale", 0.35))
            small = cv2.resize(img, (max(32, int(w * scale)), max(32, int(h * scale))), interpolation=cv2.INTER_AREA)
            img = cv2.resize(small, (w, h), interpolation=cv2.INTER_LINEAR)
            img = cv2.GaussianBlur(img, (5, 5), sigmaX=1.3)
            jpeg_quality = int(params.get("jpeg_quality", 55))
            applied_steps.append(f"down_up_resampling(scale={scale}),blur,jpeg(q={jpeg_quality})")

        elif profile == "screen_photo":
            yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
            scanline = 1.0 + 0.14 * np.sin(2.0 * np.pi * yy / 3.0)
            img = img * scanline
            img = cv2.GaussianBlur(img, (3, 3), sigmaX=0.9)
            noise = rng.normal(0.0, float(params.get("noise_std", 14.0)), size=img.shape).astype(np.float32)
            img = img + noise
            jpeg_quality = int(params.get("jpeg_quality", 50))
            applied_steps.append(f"scanline_moire,noise,jpeg(q={jpeg_quality})")

        else:
            scale = float(params.get("scale", 0.45))
            small = cv2.resize(img, (max(32, int(w * scale)), max(32, int(h * scale))), interpolation=cv2.INTER_AREA)
            reprinted = cv2.resize(small, (w, h), interpolation=cv2.INTER_CUBIC)
            blurred = cv2.GaussianBlur(reprinted, (5, 5), sigmaX=1.1)
            toner_noise = rng.normal(0.0, float(params.get("noise_std", 16.0)), size=img.shape).astype(np.float32)
            img = blurred + toner_noise
            jpeg_quality = int(params.get("jpeg_quality", 45))
            applied_steps.append(f"reprint_resample(scale={scale}),blur,toner_noise,jpeg(q={jpeg_quality})")

        u8 = np.clip(img, 0, 255).astype(np.uint8)
        ok, enc = cv2.imencode(".jpg", u8, [int(cv2.IMWRITE_JPEG_QUALITY), jpeg_quality])
        if ok:
            u8 = cv2.imdecode(enc, cv2.IMREAD_GRAYSCALE)

        transform_info = {
            "profile": profile,
            "steps": applied_steps,
            "jpeg_quality": jpeg_quality,
        }
        return u8, transform_info

    @staticmethod
    def _normalized_cross_correlation(a: np.ndarray, b: np.ndarray) -> float:
        af = a.astype(np.float32).ravel()
        bf = b.astype(np.float32).ravel()
        af = af - np.mean(af)
        bf = bf - np.mean(bf)
        denom = float(np.linalg.norm(af) * np.linalg.norm(bf))
        if denom < 1e-6:
            return 0.0
        corr = float(np.dot(af, bf) / denom)
        return max(0.0, min(1.0, (corr + 1.0) * 0.5))

    @staticmethod
    def _structural_similarity_approx(a: np.ndarray, b: np.ndarray) -> float:
        af = a.astype(np.float32)
        bf = b.astype(np.float32)
        c1 = (0.01 * 255.0) ** 2
        c2 = (0.03 * 255.0) ** 2

        mu_a = cv2.GaussianBlur(af, (11, 11), 1.5)
        mu_b = cv2.GaussianBlur(bf, (11, 11), 1.5)

        mu_a2 = mu_a * mu_a
        mu_b2 = mu_b * mu_b
        mu_ab = mu_a * mu_b

        sig_a2 = cv2.GaussianBlur(af * af, (11, 11), 1.5) - mu_a2
        sig_b2 = cv2.GaussianBlur(bf * bf, (11, 11), 1.5) - mu_b2
        sig_ab = cv2.GaussianBlur(af * bf, (11, 11), 1.5) - mu_ab

        num = (2.0 * mu_ab + c1) * (2.0 * sig_ab + c2)
        den = (mu_a2 + mu_b2 + c1) * (sig_a2 + sig_b2 + c2)
        ssim_map = num / np.maximum(den, 1e-8)
        score = float(np.mean(ssim_map))
        return max(0.0, min(1.0, score))

    def compare_patterns(
        self,
        original_gray: np.ndarray,
        candidate_gray: np.ndarray,
    ) -> Dict[str, Any]:
        h, w = original_gray.shape
        if candidate_gray.shape != (h, w):
            candidate_aligned = cv2.resize(candidate_gray, (w, h), interpolation=cv2.INTER_AREA)
        else:
            candidate_aligned = candidate_gray

        ncc = self._normalized_cross_correlation(original_gray, candidate_aligned)
        ssim = self._structural_similarity_approx(original_gray, candidate_aligned)

        orig_sharp = max(1e-5, self._compute_sharpness(original_gray))
        cand_sharp = self._compute_sharpness(candidate_aligned)
        sharpness_ratio = min(1.5, cand_sharp / orig_sharp)

        orig_noise = max(1e-5, self._compute_noise_residual(original_gray))
        cand_noise = self._compute_noise_residual(candidate_aligned)
        noise_ratio = cand_noise / orig_noise

        sharp_component = max(0.0, min(1.0, sharpness_ratio))
        similarity_score = (0.45 * ssim) + (0.35 * ncc) + (0.20 * sharp_component)

        return {
            "similarity_score": round(float(similarity_score), 4),
            "ssim_score": round(float(ssim), 4),
            "ncc_score": round(float(ncc), 4),
            "candidate_sharpness": round(float(cand_sharp), 3),
            "sharpness_ratio": round(float(sharpness_ratio), 4),
            "candidate_noise": round(float(cand_noise), 3),
            "noise_ratio": round(float(noise_ratio), 4),
        }

    def decode_image_bytes(self, image_bytes: bytes) -> Optional[np.ndarray]:
        if not image_bytes:
            return None
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        gray = cv2.imdecode(arr, cv2.IMREAD_GRAYSCALE)
        return gray

    def evaluate_candidate(
        self,
        candidate_gray: Optional[np.ndarray],
        template_id: Optional[str] = None,
        allow_auto_generate: bool = False,
        fallback_seed: Optional[str | int] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates a candidate scan image against a stored original pattern.
        Returns one of: PASS, SUSPECT_COPY, LOW_IMAGE_QUALITY_RETRY, UNKNOWN_TEMPLATE.
        """
        if candidate_gray is None or candidate_gray.size == 0:
            return {
                "cdp_status": "LOW_IMAGE_QUALITY_RETRY",
                "template_id": template_id,
                "similarity_score": 0.0,
                "confidence": 0.0,
                "is_simulated_experimental": True,
                "reason": "Unable to decode image or empty frame; please rescan clearly.",
                "metrics": {},
            }

        mean_brightness = float(np.mean(candidate_gray))
        sharpness = self._compute_sharpness(candidate_gray)
        h, w = candidate_gray.shape

        if (
            min(h, w) < 64
            or mean_brightness < self.min_brightness
            or mean_brightness > self.max_brightness
            or sharpness < self.min_sharpness_for_quality
        ):
            return {
                "cdp_status": "LOW_IMAGE_QUALITY_RETRY",
                "template_id": template_id,
                "similarity_score": 0.0,
                "confidence": 0.25,
                "is_simulated_experimental": True,
                "reason": (
                    f"Image quality check triggered rescan (resolution={w}x{h}, "
                    f"brightness={mean_brightness:.1f}, sharpness={sharpness:.1f})."
                ),
                "metrics": {
                    "resolution": f"{w}x{h}",
                    "brightness": round(mean_brightness, 2),
                    "sharpness": round(sharpness, 3),
                },
            }

        tpl: Optional[CdpTemplate] = None
        if template_id:
            try:
                safe_tid = self.sanitize_template_id(template_id)
            except ValueError:
                return {
                    "cdp_status": "UNKNOWN_TEMPLATE",
                    "template_id": template_id,
                    "similarity_score": 0.0,
                    "confidence": 0.0,
                    "is_simulated_experimental": True,
                    "reason": "Invalid template_id format.",
                    "metrics": {},
                }

            if safe_tid in self.templates:
                tpl = self.templates[safe_tid]
            elif allow_auto_generate:
                gen = self.generate_pattern(
                    template_id=safe_tid,
                    seed_input=fallback_seed if fallback_seed is not None else safe_tid,
                    size=self.default_size,
                    persist=True,
                    include_base64=False,
                )
                tpl = self.templates[gen["template_id"]]
            else:
                return {
                    "cdp_status": "UNKNOWN_TEMPLATE",
                    "template_id": safe_tid,
                    "similarity_score": 0.0,
                    "confidence": 0.0,
                    "is_simulated_experimental": True,
                    "reason": (
                        f"Reference CDP template '{safe_tid}' does not exist in registry. "
                        "Verification will not auto-mint unknown templates."
                    ),
                    "metrics": {},
                }

        if tpl is None:
            noise = self._compute_noise_residual(candidate_gray)
            standalone_sim = max(
                0.0,
                min(1.0, (sharpness / 120.0) * 0.6 + (1.0 if 2.0 <= noise <= 28.0 else 0.3) * 0.4),
            )
            status = "PASS" if standalone_sim >= self.similarity_pass_threshold else "SUSPECT_COPY"
            return {
                "cdp_status": status,
                "template_id": None,
                "similarity_score": round(standalone_sim, 4),
                "confidence": round(min(0.85, max(0.45, standalone_sim)), 4),
                "is_simulated_experimental": True,
                "reason": (
                    "Evaluated without reference template (experimental standalone texture check): "
                    + (
                        "micro-detail within expected range."
                        if status == "PASS"
                        else "degraded micro-detail indicates possible copy/reprint."
                    )
                ),
                "metrics": {
                    "brightness": round(mean_brightness, 2),
                    "sharpness": round(sharpness, 3),
                    "noise": round(noise, 3),
                },
            }

        comp = self.compare_patterns(tpl.pattern_gray, candidate_gray)
        sim = comp["similarity_score"]

        # Balanced decision rule: strong SSIM+NCC won't be falsely flagged by minor lens softness
        if sim >= self.similarity_pass_threshold and comp["noise_ratio"] <= 2.4:
            status = "PASS"
            confidence = round(min(0.95, 0.55 + (sim - self.similarity_pass_threshold) * 1.1), 4)
            reason = (
                f"Matches reference CDP '{tpl.template_id}' with similarity {sim:.2f} "
                f"(SSIM={comp['ssim_score']:.2f}, NCC={comp['ncc_score']:.2f})."
            )
        elif (
            sim < self.similarity_suspect_threshold
            or comp["noise_ratio"] > 2.4
            or (comp["sharpness_ratio"] < 0.22 and sim < self.similarity_pass_threshold)
        ):
            status = "SUSPECT_COPY"
            confidence = round(
                min(
                    0.94,
                    0.55
                    + max(0.0, self.similarity_suspect_threshold - sim) * 1.2
                    + max(0.0, comp["noise_ratio"] - 2.0) * 0.12,
                ),
                4,
            )
            reason = (
                f"Simulated CDP degradation detected against '{tpl.template_id}' "
                f"(similarity={sim:.2f}, sharpness_ratio={comp['sharpness_ratio']:.2f}, noise_ratio={comp['noise_ratio']:.2f})."
            )
        else:
            status = "LOW_IMAGE_QUALITY_RETRY"
            confidence = 0.50
            reason = (
                f"Borderline CDP similarity ({sim:.2f}) between pass and suspect thresholds; "
                "re-capture under clearer alignment/lighting or route to review."
            )

        return {
            "cdp_status": status,
            "template_id": tpl.template_id,
            "similarity_score": sim,
            "confidence": confidence,
            "is_simulated_experimental": True,
            "reason": reason,
            "metrics": {
                **comp,
                "brightness": round(mean_brightness, 2),
            },
        }