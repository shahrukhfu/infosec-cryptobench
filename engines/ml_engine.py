"""Machine Learning Password Vulnerability & Crack-Time Classifier (Random Forest)."""

from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import random
import re
import string
import time
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

FEATURE_NAMES: list[str] = [
    "length",
    "shannon_entropy",
    "upper_ratio",
    "lower_ratio",
    "digit_ratio",
    "symbol_ratio",
    "unique_char_ratio",
    "sequential_pattern_count",
    "dictionary_leetspeak_score",
    "human_template_flag",
]

CLASS_META: dict[int, tuple[str, str]] = {
    0: ("WEAK / PREDICTABLE", "danger"),
    1: ("MODERATE", "warning"),
    2: ("STRONG", "success"),
}

LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "3": "e",
    "1": "i",
    "!": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
})

COMMON_WORDS: tuple[str, ...] = tuple(
    sorted(
        {
            "password",
            "admin",
            "welcome",
            "letmein",
            "dragon",
            "master",
            "football",
            "monkey",
            "shadow",
            "qwerty",
            "iloveyou",
            "university",
            "student",
            "security",
            "summer",
            "winter",
            "spring",
            "autumn",
            "january",
            "february",
            "march",
            "april",
            "june",
            "july",
            "august",
            "september",
            "october",
            "november",
            "december",
            "sunshine",
            "princess",
            "superman",
            "batman",
            "pokemon",
            "starwars",
            "baseball",
            "basketball",
            "soccer",
            "hockey",
            "secret",
            "access",
            "system",
            "server",
            "root",
            "user",
            "login",
            "guest",
            "test",
            "pass",
            "hello",
            "world",
            "freedom",
            "computer",
            "network",
            "cyber",
            "crypto",
            "python",
            "oracle",
            "cisco",
            "google",
            "apple",
            "orange",
            "purple",
            "silver",
            "golden",
            "diamond",
            "forever",
            "always",
            "mustang",
            "thunder",
            "phoenix",
            "matrix",
            "ranger",
            "coffee",
            "cookie",
            "monday",
            "friday",
            "sunday",
            "holiday",
            "birthday",
            "awesome",
            "private",
            "company",
            "office",
            "portal",
            "backup",
            "change",
            "default",
            "charlie",
            "michael",
            "jessica",
            "ashley",
            "andrew",
            "daniel",
            "robert",
            "thomas",
            "matthew",
            "amanda",
            "jennifer",
            "angel",
            "hunter",
        },
        key=len,
        reverse=True,
    )
)

KEYBOARD_ROWS: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "qazwsxedcrfvtgbyhnujmikolp",
)

YEAR_RE = re.compile(r"(19\d{2}|20[0-3]\d)")
TITLE_DIGITS_SYM_RE = re.compile(
    r"^[A-Z][a-z]{2,}(?:[@#$%^&*._-]*)\d{2,4}[!@#$%^&*?._-]*$"
)
WORD_DIGITS_SYM_RE = re.compile(
    r"^[A-Za-z@$!03457]{4,}[._@-]?(?:19\d{2}|20[0-3]\d|\d{2,4})[!@#$%^&*?._-]*$"
)
TITLE_SYM_DIGITS_RE = re.compile(r"^[A-Z][a-z]{2,}[!@#$%^&*._-]\d{2,4}[!@#$%^&*?._-]*$")


def _count_sequential_patterns(password: str) -> int:
    """Count 3+ ascending/descending alphanumeric ASCII runs and keyboard walks."""
    if len(password) < 3:
        return 0

    lower = password.lower()
    count = 0

    # 1. Ascending / descending alphanumeric ASCII runs of length >= 3
    i = 0
    n = len(lower)
    while i < n - 2:
        if lower[i].isalnum() and lower[i + 1].isalnum():
            diff = ord(lower[i + 1]) - ord(lower[i])
            if diff in (1, -1):
                j = i + 1
                while (
                    j + 1 < n
                    and lower[j].isalnum()
                    and lower[j + 1].isalnum()
                    and (ord(lower[j + 1]) - ord(lower[j])) == diff
                ):
                    j += 1
                if j - i + 1 >= 3:
                    count += 1
                    i = j + 1
                    continue
        i += 1

    # 2. Keyboard walks (length >= 4 along QWERTY rows, plus classic 3-char prefixes)
    matched_spans: list[tuple[int, int]] = []
    for row in KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            for win in range(min(len(seq), len(lower)), 3, -1):
                for start in range(0, len(seq) - win + 1):
                    sub = seq[start : start + win]
                    idx = lower.find(sub)
                    while idx != -1:
                        span = (idx, idx + win)
                        if not any(s <= span[0] and span[1] <= e for s, e in matched_spans):
                            matched_spans.append(span)
                            count += 1
                        idx = lower.find(sub, idx + 1)

    for short_walk in ("qwe", "asd", "zxc"):
        if short_walk in lower and not any(
            lower.find(short_walk) >= s and lower.find(short_walk) + 3 <= e
            for s, e in matched_spans
        ):
            count += 1

    return count


def _analyze_dictionary(password: str) -> tuple[float, list[str], bool]:
    """Check raw and leetspeak-normalized forms for embedded common base words."""
    if not password:
        return 0.0, [], False

    lower = password.lower()
    normalized = lower.translate(LEET_MAP)

    matched_words: list[str] = []
    used_leet = False
    covered = [False] * len(normalized)

    for word in COMMON_WORDS:
        idx_norm = normalized.find(word)
        if idx_norm != -1:
            end_norm = idx_norm + len(word)
            if not all(covered[idx_norm:end_norm]):
                for pos in range(idx_norm, end_norm):
                    covered[pos] = True
                matched_words.append(word)
                if word not in lower:
                    used_leet = True

    if not matched_words:
        return 0.0, [], False

    coverage = sum(covered) / max(len(password), 1)
    score = round(min(2.0, coverage + 0.25 * len(matched_words)), 4)
    return score, matched_words, used_leet


def _detect_human_template(password: str, dict_matches: list[str]) -> tuple[int, list[str]]:
    """Detect predictable human password templates (e.g., TitleCase + digits/year + symbol)."""
    years = YEAR_RE.findall(password)
    has_letter = any(c.isalpha() for c in password)
    has_digit = any(c.isdigit() for c in password)

    if not (has_letter and has_digit):
        return 0, years

    if TITLE_DIGITS_SYM_RE.match(password) or TITLE_SYM_DIGITS_RE.match(password):
        return 1, years

    if WORD_DIGITS_SYM_RE.match(password):
        letter_count = sum(1 for c in password if c.isalpha())
        if dict_matches or letter_count >= 4:
            return 1, years

    if years and (dict_matches or re.search(r"[A-Za-z]{4,}", password)):
        # Year embedded alongside a contiguous alphabetic word (e.g., Summer2026, MyPass2025!)
        if re.match(r"^[A-Za-z@$!03457._-]+$", re.sub(YEAR_RE, "", password)):
            return 1, years

    return 0, years


class PasswordVulnerabilityModel:
    """Self-contained Random Forest password vulnerability & crack-time classifier."""

    def __init__(self, model_path: str | Path | None = None) -> None:
        base_dir = Path(__file__).resolve().parent.parent
        self.model_path = Path(model_path) if model_path else base_dir / "models" / "password_rf.joblib"
        self.model: RandomForestClassifier | None = None
        self.val_accuracy: float | None = None
        self._load_or_train()

    def _load_or_train(self) -> None:
        if self.model_path.exists():
            bundle = joblib.load(self.model_path)
            if (
                isinstance(bundle, dict)
                and "model" in bundle
                and bundle.get("feature_names") == FEATURE_NAMES
            ):
                self.model = bundle["model"]
                self.val_accuracy = bundle.get("val_accuracy")
                self.model.predict_proba(np.zeros((1, len(FEATURE_NAMES)), dtype=np.float64))
                return
        self.train_and_save_model()
        if self.model is not None:
            self.model.predict_proba(np.zeros((1, len(FEATURE_NAMES)), dtype=np.float64))

    def extract_features_with_details(self, password: str) -> tuple[dict[str, float], dict[str, Any]]:
        """Extract the 10 structural/cryptographic features plus explainability metadata."""
        length = len(password)
        if length == 0:
            empty_feats = {name: 0.0 for name in FEATURE_NAMES}
            return empty_feats, {
                "dictionary_matches": [],
                "used_leetspeak": False,
                "years_detected": [],
                "char_classes": 0,
            }

        counts = Counter(password)
        h_per_char = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
        shannon_entropy = round(h_per_char * length, 4)

        upper_cnt = sum(1 for c in password if c.isupper())
        lower_cnt = sum(1 for c in password if c.islower())
        digit_cnt = sum(1 for c in password if c.isdigit())
        symbol_cnt = sum(1 for c in password if not c.isalnum())

        upper_ratio = round(upper_cnt / length, 4)
        lower_ratio = round(lower_cnt / length, 4)
        digit_ratio = round(digit_cnt / length, 4)
        symbol_ratio = round(symbol_cnt / length, 4)
        unique_char_ratio = round(len(counts) / length, 4)

        seq_count = _count_sequential_patterns(password)
        dict_score, dict_matches, used_leet = _analyze_dictionary(password)
        template_flag, years = _detect_human_template(password, dict_matches)

        features = {
            "length": float(length),
            "shannon_entropy": float(shannon_entropy),
            "upper_ratio": float(upper_ratio),
            "lower_ratio": float(lower_ratio),
            "digit_ratio": float(digit_ratio),
            "symbol_ratio": float(symbol_ratio),
            "unique_char_ratio": float(unique_char_ratio),
            "sequential_pattern_count": float(seq_count),
            "dictionary_leetspeak_score": float(dict_score),
            "human_template_flag": float(template_flag),
        }
        char_classes = sum(1 for cnt in (upper_cnt, lower_cnt, digit_cnt, symbol_cnt) if cnt > 0)
        details = {
            "dictionary_matches": dict_matches,
            "used_leetspeak": used_leet,
            "years_detected": years,
            "char_classes": char_classes,
        }
        return features, details

    def extract_features(self, password: str) -> dict[str, Any]:
        """Extract 10 structural & cryptographic features and ordered feature vector."""
        features, _ = self.extract_features_with_details(password)
        vector = [features[name] for name in FEATURE_NAMES]
        return {**features, "vector": vector}

    def _generate_synthetic_dataset(self) -> tuple[list[str], list[int]]:
        """Generate ~3,000 realistic labeled passwords across Weak (0), Moderate (1), Strong (2)."""
        rng = random.Random(42)
        passwords: list[str] = []
        labels: list[int] = []

        leet_reverse = {
            "a": ["@", "4"],
            "e": ["3"],
            "i": ["1", "!"],
            "o": ["0"],
            "s": ["$", "5"],
            "t": ["7"],
        }
        symbols = "!@#$%^&*_-+=?"
        years = [str(y) for y in range(2018, 2031)]
        common_suffix_digits = ["1", "12", "123", "1234", "99", "01", "007", "21", "69"] + years

        def apply_leet(word: str, prob: float = 0.45) -> str:
            out = []
            for ch in word:
                if ch.lower() in leet_reverse and rng.random() < prob:
                    out.append(rng.choice(leet_reverse[ch.lower()]))
                else:
                    out.append(ch)
            return "".join(out)

        # --- Class 0: Weak / Predictable (1,000 samples) ---
        all_pool = string.ascii_letters + string.digits + "!@#$%"
        # 1) Short passwords (1-7 chars): 250
        for _ in range(250):
            ln = rng.randint(1, 7)
            passwords.append("".join(rng.choice(all_pool) for _ in range(ln)))
            labels.append(0)

        # 2) Pure dictionary words: 150
        for _ in range(150):
            w = rng.choice(COMMON_WORDS)
            variant = rng.choice([w, w.capitalize(), w.upper()])
            passwords.append(variant)
            labels.append(0)

        # 3) Keyboard walks & repeated characters: 150
        walk_bases = [
            "qwerty", "qwert", "asdfg", "asdfgh", "zxcvb", "zxcvbn",
            "123456", "12345678", "123456789", "987654321", "abcdef", "abcdefg",
            "qwertyuiop", "asdfghjkl", "1qaz2wsx", "qazwsx",
        ]
        for i in range(150):
            if i < 60:
                ch = rng.choice(string.ascii_lowercase + string.digits + "!@#")
                pw = ch * rng.randint(6, 14)
                if rng.random() < 0.35:
                    pw = pw[:-2] + rng.choice(["12", "!!", "ab"])
            else:
                base = rng.choice(walk_bases)
                if rng.random() < 0.5:
                    base = base.capitalize()
                pw = base + rng.choice(["", "123", "!", "@1", "2026", base[:3]])
            passwords.append(pw)
            labels.append(0)

        # 4) Dictionary + leetspeak + digits/years/symbols: 300
        for _ in range(300):
            w = rng.choice(COMMON_WORDS)
            if rng.random() < 0.65:
                w = w.capitalize()
            if rng.random() < 0.45:
                w = apply_leet(w, prob=0.5)
            sep = rng.choice(["", "", "", "@", "_", "-", "!"])
            dig = rng.choice(common_suffix_digits)
            trail = rng.choice(["", "!", "@", "#", "$", "!!", "!?"])
            passwords.append(f"{w}{sep}{dig}{trail}")
            labels.append(0)

        # 5) Title-Case arbitrary/seasonal word + year (2020-2030) + optional symbol: 150
        seasonal_and_human = [
            "Summer", "Winter", "Spring", "Autumn", "Project", "Campus",
            "College", "Portal", "Laptop", "Office", "Member", "Client",
            "Secure", "System", "Access", "Backup", "Server", "Golden",
            "Silver", "Falcon", "Vector", "Matrix", "Rocket", "Planet",
        ]
        for _ in range(150):
            w = rng.choice(seasonal_and_human)
            yr = str(rng.randint(2019, 2030))
            trail = rng.choice(["", "", "!", "@", "#"])
            passwords.append(f"{w}{yr}{trail}")
            labels.append(0)

        # --- Class 1: Moderate (1,000 samples) ---
        uncommon_words = [
            "birch", "lantern", "harbor", "velvet", "compass", "quartz", "glacier",
            "cedar", "marble", "thistle", "beacon", "canyon", "meadow", "anchor",
            "ember", "cobalt", "pebble", "summit", "willow", "clover", "fossil",
            "prism", "orchid", "breeze", "mosaic", "nebula", "ripple", "timber",
            "zephyr", "garnet", "topaz", "saffron", "basalt", "verge", "lichen",
        ]
        # 1) 8-11 character mixed random passwords (not dictionary, not full 12+ strong): 500
        mod_pool = string.ascii_letters + string.digits + "!@#$%&*?"
        generated_mod = 0
        while generated_mod < 500:
            ln = rng.randint(8, 11)
            pw = "".join(rng.choice(mod_pool) for _ in range(ln))
            # Ensure at least 2 classes and no accidental dict/seq/template
            feats, _ = self.extract_features_with_details(pw)
            if (
                feats["sequential_pattern_count"] == 0
                and feats["dictionary_leetspeak_score"] == 0
                and feats["human_template_flag"] == 0
                and sum(1 for k in ("upper_ratio", "lower_ratio", "digit_ratio", "symbol_ratio") if feats[k] > 0) >= 2
            ):
                passwords.append(pw)
                labels.append(1)
                generated_mod += 1

        # 2) Multi-word passphrases with partial randomness / predictable casing or separators: 300
        for _ in range(300):
            w1, w2 = rng.sample(uncommon_words, 2)
            sep = rng.choice(["-", "_", ".", ":"])
            if rng.random() < 0.7:
                w1 = w1.capitalize()
            if rng.random() < 0.5:
                w2 = w2.capitalize()
            if rng.random() < 0.5:
                pw = f"{w1}{sep}{w2}{sep}{rng.randint(10, 99)}"
            else:
                w3 = rng.choice(uncommon_words)
                pw = f"{w1}{sep}{w2}{sep}{w3}"
            passwords.append(pw)
            labels.append(1)

        # 3) 12-14 char passwords missing symbol or upper diversity (2 classes only): 200
        ld_pool = string.ascii_lowercase + string.digits
        lu_pool = string.ascii_letters
        for i in range(200):
            ln = rng.randint(12, 14)
            pool = ld_pool if i % 2 == 0 else lu_pool
            pw = "".join(rng.choice(pool) for _ in range(ln))
            feats, _ = self.extract_features_with_details(pw)
            if feats["dictionary_leetspeak_score"] == 0 and feats["sequential_pattern_count"] == 0:
                passwords.append(pw)
                labels.append(1)
            else:
                passwords.append("".join(rng.choice(ld_pool) for _ in range(10)))
                labels.append(1)

        # --- Class 2: Strong (1,000 samples) ---
        strong_generated = 0
        while strong_generated < 1000:
            ln = rng.randint(12, 22)
            # Guarantee all 4 classes distributed across random positions
            chars = [
                rng.choice(string.ascii_uppercase),
                rng.choice(string.ascii_uppercase),
                rng.choice(string.ascii_lowercase),
                rng.choice(string.ascii_lowercase),
                rng.choice(string.digits),
                rng.choice(string.digits),
                rng.choice(symbols),
                rng.choice(symbols),
            ]
            full_pool = string.ascii_letters + string.digits + symbols
            while len(chars) < ln:
                chars.append(rng.choice(full_pool))
            rng.shuffle(chars)
            pw = "".join(chars)
            feats, _ = self.extract_features_with_details(pw)
            if (
                feats["sequential_pattern_count"] == 0
                and feats["dictionary_leetspeak_score"] == 0
                and feats["human_template_flag"] == 0
                and feats["unique_char_ratio"] >= 0.65
                and feats["shannon_entropy"] >= 36.0
            ):
                passwords.append(pw)
                labels.append(2)
                strong_generated += 1

        return passwords, labels

    def train_and_save_model(self) -> float:
        """Generate synthetic dataset, train RandomForestClassifier, log accuracy, and save."""
        passwords, labels = self._generate_synthetic_dataset()
        X = np.array([self.extract_features(pw)["vector"] for pw in passwords], dtype=np.float64)
        y = np.array(labels, dtype=np.int64)

        X_train, X_val, y_train, y_val = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        clf = RandomForestClassifier(
            n_estimators=120,
            max_depth=12,
            random_state=42,
        )
        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_val)
        val_acc = float(accuracy_score(y_val, y_pred))

        self.model = clf
        self.val_accuracy = val_acc

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": clf,
                "feature_names": FEATURE_NAMES,
                "val_accuracy": val_acc,
                "n_samples": len(passwords),
            },
            self.model_path,
        )

        print(
            f"[ML Engine] Trained RandomForestClassifier on {len(passwords)} synthetic samples "
            f"| Validation Accuracy: {val_acc * 100:.2f}% | Saved -> {self.model_path}"
        )
        return val_acc

    def _build_diagnostic_reasons(
        self,
        password: str,
        pred_class: int,
        features: dict[str, float],
        details: dict[str, Any],
    ) -> list[str]:
        """Construct 2-4 concise, technical diagnostic explanations for the prediction."""
        reasons: list[str] = []
        length = int(features["length"])
        entropy = features["shannon_entropy"]
        unique_ratio = features["unique_char_ratio"]
        seq_count = int(features["sequential_pattern_count"])
        dict_matches = details["dictionary_matches"]
        used_leet = details["used_leetspeak"]
        years = details["years_detected"]
        char_classes = details["char_classes"]

        if dict_matches:
            root = dict_matches[0]
            if used_leet:
                reasons.append(
                    f"Leetspeak dictionary root ('{root}') detected despite {length}-character length"
                )
            else:
                reasons.append(
                    f"Dictionary root ('{root}') embedded in password despite {length}-character length"
                )

        if features["human_template_flag"] > 0:
            if years:
                reasons.append(
                    f"Predictable Title-Case + year/digits ({years[0]}) human template vulnerable to rule-based attacks"
                )
            else:
                reasons.append(
                    "Predictable Title-Case + trailing digit/symbol structure vulnerable to mask attacks"
                )
        elif years:
            reasons.append(
                f"Predictable calendar year token ({years[0]}) reduces effective brute-force entropy"
            )

        if seq_count > 0:
            reasons.append(
                f"Detected {seq_count} sequential ASCII or keyboard-walk run(s) (e.g., abc, 123, qwerty)"
            )

        if length < 8:
            reasons.append(
                f"Short password length ({length} chars) allows rapid exhaustive or hybrid enumeration"
            )

        if unique_ratio < 0.65:
            reasons.append(
                f"Low character uniqueness ratio ({unique_ratio:.2f}) indicates repeated characters"
            )

        if pred_class == 2:
            if not any("Shannon entropy" in r for r in reasons):
                reasons.append(
                    f"High Shannon entropy ({entropy:.1f} bits) with uniform character distribution"
                )
            if not dict_matches and seq_count == 0 and features["human_template_flag"] == 0:
                reasons.append(
                    "Zero dictionary roots, keyboard walks, or predictable human templates detected"
                )
            reasons.append(
                f"All {char_classes}/4 character classes interleaved ({length} chars, {unique_ratio:.2f} unique ratio)"
            )
        elif pred_class == 1:
            if char_classes < 4:
                reasons.append(
                    f"Incomplete character class diversity ({char_classes}/4 classes) limits keyspace density"
                )
            if 8 <= length <= 11:
                reasons.append(
                    f"Moderate length ({length} chars, {entropy:.1f} entropy bits) offers partial resistance only"
                )
            elif len(reasons) < 2:
                reasons.append(
                    f"Moderate Shannon entropy ({entropy:.1f} bits) with structured or non-random segments"
                )
        else:
            if len(reasons) < 2:
                reasons.append(
                    f"Low effective structural entropy ({entropy:.1f} bits) relative to dictionary/rule-based cracking"
                )

        # Deduplicate while preserving order and cap to 2-4 bullets
        deduped: list[str] = []
        for r in reasons:
            if r not in deduped:
                deduped.append(r)

        if len(deduped) < 2:
            deduped.append(
                f"Measured Shannon entropy: {entropy:.1f} bits across {char_classes}/4 character classes"
            )

        return deduped[:4]

    def predict(self, password: str) -> dict[str, Any]:
        """Classify password vulnerability and return probabilities, metrics, and explanations."""
        if not isinstance(password, str) or not password:
            raise ValueError("Password must be a non-empty string.")
        if self.model is None:
            self._load_or_train()

        t0 = time.perf_counter()
        features, details = self.extract_features_with_details(password)
        vector = np.array([[features[name] for name in FEATURE_NAMES]], dtype=np.float64)

        probs = self.model.predict_proba(vector)[0]
        classes = list(self.model.classes_)
        prob_by_class = {int(cls): float(p) for cls, p in zip(classes, probs)}

        pred_class = max(prob_by_class, key=lambda k: prob_by_class[k])
        label, severity = CLASS_META[pred_class]
        confidence = round(prob_by_class[pred_class] * 100.0, 1)

        reasons = self._build_diagnostic_reasons(password, pred_class, features, details)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return {
            "label": label,
            "severity": severity,
            "confidence": confidence,
            "class_probabilities": {
                CLASS_META[0][0]: round(prob_by_class.get(0, 0.0) * 100.0, 1),
                CLASS_META[1][0]: round(prob_by_class.get(1, 0.0) * 100.0, 1),
                CLASS_META[2][0]: round(prob_by_class.get(2, 0.0) * 100.0, 1),
            },
            "metrics": {
                "length": int(features["length"]),
                "shannon_entropy_bits": round(float(features["shannon_entropy"]), 1),
                "unique_char_ratio": round(float(features["unique_char_ratio"]), 2),
                "sequential_patterns": int(features["sequential_pattern_count"]),
                "dictionary_match": bool(features["dictionary_leetspeak_score"] > 0),
                "dictionary_matches": details["dictionary_matches"],
                "human_template_detected": bool(features["human_template_flag"] > 0),
                "years_detected": details["years_detected"],
            },
            "diagnostic_reasons": reasons,
            "inference_ms": round(elapsed_ms, 2),
        }
