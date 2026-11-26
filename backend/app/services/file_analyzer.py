import os
import io
import re
import csv
import struct
import hashlib
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional
from PIL import Image

from app.schemas.file_analysis import (
    FileIndicatorItem,
    FileMetadataDetails,
    FileAnalysisResponse,
)

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB limit
MAX_ZIP_ENTRIES = 500
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB max uncompressed
MAX_COMPRESSION_RATIO = 50.0  # 50:1 zip bomb threshold

# Supported extensions
SUPPORTED_EXTENSIONS = {
    ".pdf", ".docx", ".docm", ".xlsx", ".txt", ".csv", ".png", ".jpg", ".jpeg", ".zip"
}

# Dangerous executable extensions inside archives or masqueraded
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".scr",
    ".pif", ".com", ".hta", ".cpl", ".iso", ".img", ".vhd", ".jar", ".wsf"
}

# Nested archive extensions
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab"}

def compute_sha256(data: bytes) -> str:
    """Compute cryptographic SHA-256 hash of byte content."""
    return hashlib.sha256(data).hexdigest()

def format_file_size(size_bytes: int) -> str:
    """Format bytes into readable size string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.2f} MB"

def detect_file_signature(file_bytes: bytes, filename: str) -> Tuple[str, str, bool, Optional[str]]:
    """Determine actual file format from magic bytes, check for extension mismatch, and reject unsupported formats.
    
    Returns (detected_format, magic_signature, is_mismatch, mismatch_details).
    """
    _, ext = os.path.splitext(filename.lower())

    # Detect dangerous executable headers immediately
    if file_bytes.startswith(b"MZ"):
        raise ValueError("Unsupported file format: Windows PE executable/DLL detected. PhishGuard accepts documents, data files, images, and ZIP archives only.")
    if file_bytes.startswith(b"\x7fELF"):
        raise ValueError("Unsupported file format: Linux ELF binary detected. Executable files are not accepted.")
    if file_bytes.startswith(b"\xca\xfe\xba\xbe") or file_bytes.startswith(b"\xcf\xfa\xed\xfe"):
        raise ValueError("Unsupported file format: Mach-O binary detected. Executable files are not accepted.")

    # Detect legacy Office OLE2 compound files
    if file_bytes.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        raise ValueError(
            "Unsupported legacy Office format: Legacy binary .doc and .xls files are not supported. "
            "Please convert to modern OpenXML format (.docx, .docm, .xlsx) for static inspection."
        )

    # 1. PDF Signature
    if file_bytes.startswith(b"%PDF-"):
        magic_sig = "%PDF-"
        detected_fmt = "PDF"
        is_mismatch = ext != ".pdf"
        mismatch_details = f"File contains PDF magic header (%PDF-) but claims extension '{ext}'." if is_mismatch else None
        return detected_fmt, magic_sig, is_mismatch, mismatch_details

    # 2. PNG Signature
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        magic_sig = "\\x89PNG\\r\\n\\x1a\\n"
        detected_fmt = "PNG"
        is_mismatch = ext != ".png"
        mismatch_details = f"File contains PNG magic header but claims extension '{ext}'." if is_mismatch else None
        return detected_fmt, magic_sig, is_mismatch, mismatch_details

    # 3. JPEG Signature
    if file_bytes.startswith(b"\xff\xd8\xff"):
        magic_sig = "\\xFF\\xD8\\xFF"
        detected_fmt = "JPEG"
        is_mismatch = ext not in (".jpg", ".jpeg")
        mismatch_details = f"File contains JPEG magic header but claims extension '{ext}'." if is_mismatch else None
        return detected_fmt, magic_sig, is_mismatch, mismatch_details

    # 4. ZIP-based containers (ZIP, DOCX, DOCM, XLSX)
    if file_bytes.startswith(b"PK\x03\x04") or file_bytes.startswith(b"PK\x05\x06") or file_bytes.startswith(b"PK\x07\x08"):
        magic_sig = "PK (ZIP Container)"
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                namelist = zf.namelist()
                has_word = any(n.startswith("word/") for n in namelist)
                has_vba = any("vbaProject.bin" in n for n in namelist)
                has_xl = any(n.startswith("xl/") for n in namelist)

                if has_word:
                    detected_fmt = "DOCM" if has_vba else "DOCX"
                elif has_xl:
                    detected_fmt = "XLSX"
                else:
                    detected_fmt = "ZIP"
        except Exception:
            detected_fmt = "ZIP"

        expected_exts = {
            "DOCX": {".docx"},
            "DOCM": {".docm"},
            "XLSX": {".xlsx"},
            "ZIP": {".zip"},
        }
        allowed = expected_exts.get(detected_fmt, {".zip"})
        is_mismatch = ext not in allowed
        mismatch_details = f"Container format is {detected_fmt} but filename claims extension '{ext}'." if is_mismatch else None
        return detected_fmt, magic_sig, is_mismatch, mismatch_details

    # 5. Strict extension allowlist enforcement before plaintext fallback analysis
    # Unsupported extensions (.bat, .ps1, .sh, .vbs, .py, .js, etc.) must be rejected immediately
    # with HTTP 400 and must never be classified as TXT.
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file format: Extension '{ext or '(no extension)'}' is not supported. "
            f"Supported formats: .pdf, .docx, .docm, .xlsx, .txt, .csv, .png, .jpg, .jpeg, .zip."
        )

    # 6. Text / CSV detection (only for supported text formats: .txt, .csv)
    # Must be valid printable text without binary null bytes
    if ext in (".txt", ".csv") and b"\x00" not in file_bytes:
        try:
            sample = file_bytes[:4096].decode("utf-8", errors="replace")
            if ext == ".csv":
                return "CSV", "Plaintext / CSV Delimited", False, None
            else:
                return "TXT", "Plaintext / UTF-8", False, None
        except Exception:
            pass

    # If extension is in supported list but magic doesn't match
    if ext in SUPPORTED_EXTENSIONS:
        return "UNKNOWN", "Unrecognized or Corrupted", True, f"File with extension '{ext}' has an invalid or corrupted signature."

    raise ValueError(f"Unsupported file format: Extension '{ext}' is not supported. Supported formats: .pdf, .docx, .docm, .xlsx, .txt, .csv, .png, .jpg, .jpeg, .zip.")

class FileAnalyzerEngine:
    """Defensive Static File Phishing and Threat Analyzer Engine.
    
    Strictly offline, evidence-backed inspection.
    Never executes files, runs macros, or visits extracted URLs.
    Every finding includes method, evidence, and score impact.
    """

    def __init__(self, file_bytes: bytes, filename: str):
        if not file_bytes or len(file_bytes) == 0:
            raise ValueError("File is empty (0 bytes). Please upload a valid file.")

        if len(file_bytes) > MAX_UPLOAD_SIZE_BYTES:
            raise ValueError(f"File size ({len(file_bytes) / (1024*1024):.2f} MB) exceeds maximum allowed limit of 10 MB.")

        self.file_bytes = file_bytes
        self.filename = os.path.basename(filename.strip())
        if not self.filename:
            self.filename = "unnamed_payload"

        self.file_size = len(file_bytes)
        self.sha256 = compute_sha256(file_bytes)
        _, self.claimed_extension = os.path.splitext(self.filename.lower())

        self.detected_format, self.magic_signature, self.is_mismatch, self.mismatch_details = detect_file_signature(
            self.file_bytes, self.filename
        )

        self.extraction_status = "Complete"
        self.format_metadata: Dict[str, Any] = {}
        self.indicators: List[FileIndicatorItem] = []
        self.indicator_categories = set()

        self.risk_score = 0
        self.risk_level = "Low"
        self.threat_category = "No suspicious indicators detected"
        self.confidence = "High"
        self.verdict = "No suspicious indicators detected"
        self.detailed_verdict = ""
        self.recommendations: List[str] = []
        self.limitations: List[str] = []

    def execute_analysis(self) -> Dict[str, Any]:
        """Perform static structural inspection based on detected format."""
        # 1. Extension vs content mismatch check
        if self.is_mismatch and self.mismatch_details:
            self.indicator_categories.add("signature_mismatch")
            self.indicators.append(
                FileIndicatorItem(
                    category="Packaging & Signature",
                    severity="HIGH",
                    name="File Extension and Magic Byte Mismatch",
                    explanation="The physical file format does not match the extension specified in the filename. Extension masquerading is a common evasion technique.",
                    evidence=self.mismatch_details,
                    detection_method="Magic Byte Signature Comparator",
                    score_impact=25,
                )
            )

        # 2. Format-specific static inspection
        if self.detected_format == "PDF":
            self._analyze_pdf()
        elif self.detected_format in ("DOCX", "DOCM"):
            self._analyze_ooxml_doc()
        elif self.detected_format == "XLSX":
            self._analyze_ooxml_excel()
        elif self.detected_format in ("TXT", "CSV"):
            self._analyze_text_csv()
        elif self.detected_format in ("PNG", "JPEG"):
            self._analyze_image()
        elif self.detected_format == "ZIP":
            self._analyze_zip()
        else:
            self.extraction_status = "Unsupported"

        # 3. Calculate transparent risk score
        self._calculate_risk_and_verdict()

        # 4. Compile recommendations and defensive limitations
        self._generate_recommendations()

        metadata_details = FileMetadataDetails(
            filename=self.filename,
            detected_format=self.detected_format,
            claimed_extension=self.claimed_extension,
            file_size_bytes=self.file_size,
            file_size_formatted=format_file_size(self.file_size),
            sha256=self.sha256,
            magic_signature=self.magic_signature,
            is_extension_mismatch=self.is_mismatch,
            mismatch_details=self.mismatch_details,
            extraction_status=self.extraction_status,
            format_specific_metadata=self.format_metadata,
        )

        return {
            "name": self.filename,
            "metadata": metadata_details,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "threat_category": self.threat_category,
            "confidence": self.confidence,
            "verdict": self.verdict,
            "detailed_verdict": self.detailed_verdict,
            "detected_indicators": self.indicators,
            "recommendations": self.recommendations,
            "limitations": self.limitations,
            "disclaimer": "This assessment uses static file analysis and structural heuristics. It does not execute files or confirm whether a file is completely safe or free of unknown threats.",
            "created_at": datetime.now(timezone.utc),
        }

    # -------------------------------------------------------------
    # Format-Specific Static Parsers
    # -------------------------------------------------------------

    def _analyze_pdf(self):
        """Inspect PDF structural tokens, metadata, and active objects without execution."""
        data = self.file_bytes
        # Structural integrity
        has_eof = b"%%EOF" in data[-2048:]
        self.format_metadata["has_eof_marker"] = has_eof
        self.format_metadata["pdf_version"] = "Unknown"

        # Extract version
        v_match = re.search(rb"%PDF-(\d+\.\d+)", data[:32])
        if v_match:
            self.format_metadata["pdf_version"] = v_match.group(1).decode("ascii", errors="replace")

        if not has_eof:
            self.indicator_categories.add("malformed_pdf")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="HIGH",
                    name="Missing or Malformed PDF EOF Marker",
                    explanation="The PDF file lacks the standard '%%EOF' end-of-file trailer marker. Malformed trailers are frequently used in file-corruption or parser-confusion attacks.",
                    evidence="No '%%EOF' detected in trailing 2048 bytes",
                    detection_method="PDF Trailer Parser",
                    score_impact=20,
                )
            )

        # Extract metadata
        meta_keys = ["Title", "Author", "Creator", "Producer", "CreationDate", "ModDate"]
        for key in meta_keys:
            m = re.search(rb"/" + key.encode() + rb"\s*\(([^)]*)\)", data)
            if m:
                val = m.group(1).decode("latin-1", errors="replace").strip()
                self.format_metadata[key.lower()] = val if val else "Not available"
            else:
                self.format_metadata[key.lower()] = "Not available"

        # Check /Encrypt
        if b"/Encrypt" in data:
            self.format_metadata["encrypted"] = True
            self.indicator_categories.add("encrypted_content")
            self.indicators.append(
                FileIndicatorItem(
                    category="Packaging & Signature",
                    severity="LOW",
                    name="Encrypted / Password-Protected PDF Object",
                    explanation="Document structure contains an '/Encrypt' dictionary. Encrypted containers prevent inspection of internal streams until credentials are provided.",
                    evidence="Object contains '/Encrypt' token",
                    detection_method="PDF Lexical Scanner",
                    score_impact=5,
                )
            )
        else:
            self.format_metadata["encrypted"] = False

        # Check /Launch action (Critical)
        launch_matches = re.findall(rb"/Launch\b", data)
        if launch_matches:
            self.indicator_categories.add("launch_action")
            self.indicators.append(
                FileIndicatorItem(
                    category="Executable Code",
                    severity="CRITICAL",
                    name="PDF Launch Action Detected (/Launch)",
                    explanation="Document contains '/Launch' dictionary actions intended to execute external programs or commands on the host operating system.",
                    evidence=f"Detected {len(launch_matches)} occurrence(s) of '/Launch' token",
                    detection_method="PDF Lexical Scanner",
                    score_impact=35,
                )
            )

        # Check /JavaScript or /JS (Medium)
        js_matches = re.findall(rb"/(?:JavaScript|JS)\b", data)
        if js_matches:
            self.indicator_categories.add("pdf_javascript")
            self.indicators.append(
                FileIndicatorItem(
                    category="Script & Macros",
                    severity="MEDIUM",
                    name="Embedded PDF JavaScript Action (/JavaScript)",
                    explanation="Document contains '/JavaScript' or '/JS' action streams. While sometimes used in dynamic PDF forms, embedded scripts can trigger reader vulnerabilities.",
                    evidence=f"Detected {len(js_matches)} occurrence(s) of JavaScript action tokens",
                    detection_method="PDF Lexical Scanner",
                    score_impact=18,
                )
            )

        # Check /EmbeddedFiles or /Filespec
        emb_matches = re.findall(rb"/(?:EmbeddedFiles|Filespec|EF)\b", data)
        if emb_matches:
            self.indicator_categories.add("embedded_files")
            self.indicators.append(
                FileIndicatorItem(
                    category="Packaging & Signature",
                    severity="HIGH",
                    name="Embedded File Attachments (/EmbeddedFiles)",
                    explanation="Document structure packages embedded attachment streams ('/EmbeddedFiles' or '/EF'). Adversaries use embedded attachments to smuggle secondary payloads past mail gateways.",
                    evidence=f"Detected {len(emb_matches)} embedded file dictionary tokens",
                    detection_method="PDF Lexical Scanner",
                    score_impact=22,
                )
            )

        # Check /URI hyperlinks
        uri_matches = re.findall(rb"/URI\s*\(([^)]+)\)", data)
        self.format_metadata["extracted_uris_count"] = len(uri_matches)
        suspicious_uris = []
        for raw_uri in uri_matches:
            uri_str = raw_uri.decode("latin-1", errors="replace")
            if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', uri_str) or re.search(r'\.(?:xyz|top|click|buzz|rest|stream)\b', uri_str, re.IGNORECASE):
                suspicious_uris.append(uri_str)

        if suspicious_uris:
            self.indicator_categories.add("suspicious_hyperlinks")
            self.indicators.append(
                FileIndicatorItem(
                    category="Hyperlinks & Relationships",
                    severity="HIGH",
                    name="High-Risk Embedded Hyperlink Destination",
                    explanation="PDF contains hyperlinks directing users to raw IP addresses or high-risk disposable top-level domains.",
                    evidence=f"Target: '{suspicious_uris[0][:60]}'",
                    detection_method="PDF URI Parser",
                    score_impact=20,
                )
            )

    def _analyze_ooxml_doc(self):
        """Inspect Microsoft Word (.docx / .docm) OOXML archive structure."""
        try:
            with zipfile.ZipFile(io.BytesIO(self.file_bytes), "r") as zf:
                namelist = zf.namelist()
                self.format_metadata["entry_count"] = len(namelist)

                # Check for macro projects
                has_vba = any("vbaProject.bin" in name for name in namelist) or any(name.startswith("word/vba") for name in namelist)
                self.format_metadata["has_vba_macros"] = has_vba

                if has_vba:
                    if self.claimed_extension == ".docx":
                        # Disguised macro in standard .docx
                        self.indicator_categories.add("disguised_macro")
                        self.indicators.append(
                            FileIndicatorItem(
                                category="Script & Macros",
                                severity="CRITICAL",
                                name="Disguised Macro Project in Standard .docx",
                                explanation="Standard .docx files are prohibited from containing macro code. The archive contains 'vbaProject.bin', indicating deliberate extension obfuscation.",
                                evidence="Found 'word/vbaProject.bin' in standard .docx container",
                                detection_method="OOXML Package Inspector",
                                score_impact=35,
                            )
                        )
                    else:
                        # Legitimate .docm macro presence
                        self.indicator_categories.add("macro_enabled")
                        self.indicators.append(
                            FileIndicatorItem(
                                category="Script & Macros",
                                severity="MEDIUM",
                                name="Macro-Enabled Document Code (VBA Project)",
                                explanation="Document contains a compiled Visual Basic for Applications (VBA) macro project. Macros require user consent to run but pose automated code-execution risks.",
                                evidence="Found 'word/vbaProject.bin' in .docm container",
                                detection_method="OOXML Package Inspector",
                                score_impact=15,
                            )
                        )

                # Inspect relationships for external template injection and external links
                external_targets = []
                template_injections = []
                for name in namelist:
                    if name.endswith(".rels"):
                        try:
                            rel_xml = zf.read(name)
                            root = ET.fromstring(rel_xml)
                            for child in root:
                                target_mode = child.attrib.get("TargetMode", "")
                                target = child.attrib.get("Target", "")
                                rel_type = child.attrib.get("Type", "")

                                if target_mode == "External":
                                    external_targets.append(target)
                                    if "attachedTemplate" in rel_type or target.endswith((".dotm", ".dot", ".docm")):
                                        template_injections.append(target)
                        except Exception:
                            pass

                self.format_metadata["external_relationships_count"] = len(external_targets)
                if template_injections:
                    self.indicator_categories.add("template_injection")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Hyperlinks & Relationships",
                            severity="CRITICAL",
                            name="Remote Template Injection Reference",
                            explanation="The document defines an external attached template targeting a remote server. When opened, Office attempts to fetch and execute remote macros from this URL.",
                            evidence=f"Target: '{template_injections[0][:60]}'",
                            detection_method="OOXML Relationship Parser",
                            score_impact=35,
                        )
                    )
                elif external_targets:
                    suspicious_ext = [t for t in external_targets if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', t)]
                    if suspicious_ext:
                        self.indicator_categories.add("suspicious_external_rel")
                        self.indicators.append(
                            FileIndicatorItem(
                                category="Hyperlinks & Relationships",
                                severity="HIGH",
                                name="External Relationship Targeting Raw IP Address",
                                explanation="Document defines external relationship targets pointing to raw IP infrastructure.",
                                evidence=f"Target: '{suspicious_ext[0][:60]}'",
                                detection_method="OOXML Relationship Parser",
                                score_impact=20,
                            )
                        )

                # Check for embedded objects
                embeddings = [n for n in namelist if n.startswith("word/embeddings/")]
                self.format_metadata["embedded_objects_count"] = len(embeddings)
                if embeddings:
                    self.indicator_categories.add("embedded_objects")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Packaging & Signature",
                            severity="HIGH",
                            name="Embedded OLE / Binary Package Objects",
                            explanation=f"Document packages {len(embeddings)} embedded object(s) in 'word/embeddings/'. Adversaries embed malicious binaries or scripts as OLE objects.",
                            evidence=", ".join(embeddings[:3]),
                            detection_method="OOXML Package Inspector",
                            score_impact=22,
                        )
                    )

                # Extract metadata
                self._extract_ooxml_metadata(zf)
        except zipfile.BadZipFile:
            self.extraction_status = "Extraction failed"
            self.indicator_categories.add("corrupted_container")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="HIGH",
                    name="Corrupted or Truncated OOXML ZIP Container",
                    explanation="The Word document cannot be parsed as a valid ZIP archive. Indicates file corruption or intentional parser evasion.",
                    evidence="zipfile.BadZipFile: File is not a zip file",
                    detection_method="OOXML Archive Validator",
                    score_impact=25,
                )
            )

    def _analyze_ooxml_excel(self):
        """Inspect Microsoft Excel (.xlsx) workbook XML and relationships."""
        try:
            with zipfile.ZipFile(io.BytesIO(self.file_bytes), "r") as zf:
                namelist = zf.namelist()
                self.format_metadata["entry_count"] = len(namelist)

                # Check for macro projects in xlsx
                has_vba = any("vbaProject.bin" in name for name in namelist)
                self.format_metadata["has_vba_macros"] = has_vba
                if has_vba:
                    self.indicator_categories.add("disguised_macro")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Script & Macros",
                            severity="CRITICAL",
                            name="Disguised Macro Project in Standard .xlsx",
                            explanation="Standard .xlsx spreadsheets must not contain VBA projects. Presence of 'xl/vbaProject.bin' indicates macro disguise.",
                            evidence="Found 'xl/vbaProject.bin' in .xlsx container",
                            detection_method="OOXML Package Inspector",
                            score_impact=35,
                        )
                    )

                # Check hidden sheets in xl/workbook.xml
                hidden_sheets = []
                if "xl/workbook.xml" in namelist:
                    try:
                        wb_xml = zf.read("xl/workbook.xml")
                        root = ET.fromstring(wb_xml)
                        for sheet in root.iter():
                            if sheet.tag.endswith("sheet"):
                                state = sheet.attrib.get("state", "").lower()
                                name = sheet.attrib.get("name", "Unnamed")
                                if state in ("hidden", "veryhidden"):
                                    hidden_sheets.append(f"{name} ({state})")
                    except Exception:
                        pass

                self.format_metadata["hidden_sheets"] = hidden_sheets if hidden_sheets else "Not detected"
                if hidden_sheets:
                    self.indicator_categories.add("hidden_sheets")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Structural Anomaly",
                            severity="LOW",
                            name=f"Hidden Spreadsheet Worksheets ({len(hidden_sheets)} sheets)",
                            explanation="Workbook defines sheets configured with 'hidden' or 'veryHidden' visibility state. Frequently used to conceal malicious formulas or secondary payloads.",
                            evidence=", ".join(hidden_sheets[:3]),
                            detection_method="Excel Workbook XML Inspector",
                            score_impact=5,
                        )
                    )

                # Inspect sheet formulas for suspicious functions
                suspicious_formulas = []
                for name in namelist:
                    if name.startswith("xl/worksheets/sheet") and name.endswith(".xml"):
                        try:
                            sheet_xml = zf.read(name)
                            root = ET.fromstring(sheet_xml)
                            for f_elem in root.iter():
                                if f_elem.tag.endswith("f") and f_elem.text:
                                    f_text = f_elem.text.upper()
                                    if any(fn in f_text for fn in ["WEBSERVICE(", "ENCODEURL(", "EXEC(", "CALL(", "DDE(", "HYPERLINK("]):
                                        suspicious_formulas.append(f_elem.text.strip())
                        except Exception:
                            pass

                self.format_metadata["suspicious_formulas_count"] = len(suspicious_formulas)
                if suspicious_formulas:
                    has_exec = any(any(fn in f.upper() for fn in ["EXEC(", "CALL(", "DDE("]) for f in suspicious_formulas)
                    sev = "CRITICAL" if has_exec else "HIGH"
                    impact = 35 if has_exec else 22
                    self.indicator_categories.add("formula_injection")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Formulas & Injection",
                            severity=sev,
                            name="High-Risk Spreadsheet Formulas (DDE / Remote Fetch)" if sev == "HIGH" else "Arbitrary Execution Spreadsheet Formulas (CALL / EXEC / DDE)",
                            explanation="Worksheet contains formulas capable of executing external commands, fetching remote web resources (WEBSERVICE), or invoking Windows API functions (CALL/DDE).",
                            evidence=f"Formula: '{suspicious_formulas[0][:60]}'",
                            detection_method="Excel Formula Inspector",
                            score_impact=impact,
                        )
                    )

                # Check external relationships
                external_targets = []
                for name in namelist:
                    if name.endswith(".rels"):
                        try:
                            rel_xml = zf.read(name)
                            root = ET.fromstring(rel_xml)
                            for child in root:
                                if child.attrib.get("TargetMode") == "External":
                                    external_targets.append(child.attrib.get("Target", ""))
                        except Exception:
                            pass

                self.format_metadata["external_links_count"] = len(external_targets)
                if external_targets:
                    self.indicator_categories.add("external_workbook_links")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Hyperlinks & Relationships",
                            severity="MEDIUM",
                            name="External Workbook Relationship Targets",
                            explanation=f"Workbook references {len(external_targets)} external link target(s). External relationships can be abused for data exfiltration or phishing.",
                            evidence=f"Target: '{external_targets[0][:60]}'",
                            detection_method="OOXML Relationship Parser",
                            score_impact=10,
                        )
                    )

                # Extract metadata
                self._extract_ooxml_metadata(zf)
        except zipfile.BadZipFile:
            self.extraction_status = "Extraction failed"
            self.indicator_categories.add("corrupted_container")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="HIGH",
                    name="Corrupted or Truncated Excel Container",
                    explanation="The Excel spreadsheet cannot be parsed as a valid ZIP archive.",
                    evidence="zipfile.BadZipFile: File is not a zip file",
                    detection_method="OOXML Archive Validator",
                    score_impact=25,
                )
            )

    def _extract_ooxml_metadata(self, zf: zipfile.ZipFile):
        """Extract Dublin Core metadata from docProps/core.xml."""
        if "docProps/core.xml" in zf.namelist():
            try:
                core_xml = zf.read("docProps/core.xml")
                root = ET.fromstring(core_xml)
                for elem in root:
                    tag_name = elem.tag.split("}")[-1]
                    val = elem.text.strip() if elem.text else "Not available"
                    self.format_metadata[tag_name] = val
            except Exception:
                pass
        else:
            self.format_metadata["author"] = "Not available"
            self.format_metadata["created"] = "Not available"

    def _analyze_text_csv(self):
        """Inspect plain text and CSV files for formula injection, null bytes, and script commands."""
        # 1. Binary null byte check
        if b"\x00" in self.file_bytes:
            self.indicator_categories.add("binary_in_text")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="CRITICAL",
                    name="Binary Null Bytes in Plaintext File",
                    explanation="The file claims to be plain text or CSV but contains raw null bytes (\\x00). Indicates a compiled binary, executable, or obfuscated payload disguised as text.",
                    evidence="Found '\\x00' byte sequence in text stream",
                    detection_method="Plaintext Stream Validator",
                    score_impact=35,
                )
            )
            return

        try:
            text = self.file_bytes.decode("utf-8", errors="replace")
        except Exception:
            text = self.file_bytes.decode("latin-1", errors="replace")

        lines = text.splitlines()
        self.format_metadata["line_count"] = len(lines)
        self.format_metadata["character_count"] = len(text)

        # 2. CSV Formula Injection check
        if self.detected_format == "CSV":
            injected_cells = []
            try:
                reader = csv.reader(io.StringIO(text))
                for row_idx, row in enumerate(reader):
                    for col_idx, cell in enumerate(row):
                        cleaned = cell.strip()
                        # Check for DDE formula prefixes: =, +, -, @
                        if cleaned.startswith(("=", "+", "-", "@")) and len(cleaned) > 1:
                            upper_cell = cleaned.upper()
                            # Check for command execution keywords
                            if any(cmd in upper_cell for cmd in ["CMD", "POWERSHELL", "MSHTA", "RUNDLL32", "CERTUTIL", "CSCRIPT", "CALC", "REGSVR32"]):
                                injected_cells.append(f"Row {row_idx+1}, Col {col_idx+1}: '{cleaned[:40]}'")
            except Exception:
                pass

            self.format_metadata["csv_injection_cells_count"] = len(injected_cells)
            if injected_cells:
                self.indicator_categories.add("csv_injection")
                self.indicators.append(
                    FileIndicatorItem(
                        category="Formulas & Injection",
                        severity="CRITICAL",
                        name="CSV Formula Injection (Dynamic Data Exchange / DDE)",
                        explanation="Spreadsheet cell begins with a formula trigger character (=, +, -, @) executing system binaries (e.g. cmd.exe, powershell). When opened in Excel, this attempts arbitrary process launch.",
                        evidence=injected_cells[0],
                        detection_method="CSV Delimited Cell Inspector",
                        score_impact=35,
                    )
                )

        # 3. Potentially dangerous script / shell command patterns
        script_patterns = [
            (r"\bpowershell(?:\.exe)?\s+-[eE][a-zA-Z0-9/+=]+", "Base64-Encoded PowerShell Invocation"),
            (r"\bInvoke-Expression\b|\bIEX\s*\(", "PowerShell Dynamic Execution (IEX)"),
            (r"\bcmd(?:\.exe)?\s*/[cC]\b", "Direct Windows Command Shell Spawn"),
            (r"\b(?:wget|curl)\s+-[^\n]*https?://", "Command-Line File Retrieval Utility"),
            (r"<script[\s\S]*?>[\s\S]*?<\/script>", "Embedded HTML Script Block"),
        ]

        found_scripts = []
        for pat, name in script_patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                found_scripts.append((name, m.group(0)[:60]))

        if found_scripts:
            self.indicator_categories.add("dangerous_scripts")
            self.indicators.append(
                FileIndicatorItem(
                    category="Script & Macros",
                    severity="HIGH",
                    name=f"Potentially Dangerous Script Command Pattern: {found_scripts[0][0]}",
                    explanation="File contents include command-line execution or script injection primitives typically observed in staging droppers or download cradles.",
                    evidence=f"Evidence: '{found_scripts[0][1]}'",
                    detection_method="Text Content Pattern Scanner",
                    score_impact=22,
                )
            )

        # 4. Social engineering and urgency pressure language
        urgency_patterns = [
            (r"\b(account|mailbox|service|access|card)\s+(suspended|terminated|disabled|locked|closed|blocked)\b", "Account Suspension Threat"),
            (r"\b(immediate(ly)?|urgent(ly)?)\s+(action|attention|verification|response|update)\b", "Immediate Action Demand"),
            (r"\baction\s+required\s+immediately\b", "Immediate Action Required"),
            (r"\bfinal\s+warning\b", "Final Warning Coercion"),
            (r"\bwithin\s+(?:24|48|12|1|2|3)\s*(?:hours?|hrs?|mins?|minutes?)\b", "Arbitrary Countdown Constraint"),
            (r"\bsecurity\s+alert:\s+unauthorized\s+access\b", "Fabricated Intrusion Alert"),
        ]
        found_urgency = []
        for pat, desc in urgency_patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                found_urgency.append((desc, m.group(0)[:60]))
                break  # Deduplicate: capture highest-priority match to avoid artificial stacking

        if found_urgency:
            self.indicator_categories.add("social_engineering")
            self.indicators.append(
                FileIndicatorItem(
                    category="Social Engineering & Urgency",
                    severity="MEDIUM",
                    name="Psychological Urgency & Pressure Manipulation",
                    explanation=f"Text content exhibits artificial urgency cues ('{found_urgency[0][0]}') engineered to induce panic or prompt unverified compliance.",
                    evidence=f"Evidence: '{found_urgency[0][1]}'",
                    detection_method="Text Social Engineering Heuristic",
                    score_impact=16,
                )
            )

        # 5. Credential harvesting and authentication secrets solicitation
        credential_patterns = [
            (r"\b(enter|confirm|verify|update|reset|provide)\s+(?:your\s+)?(?:password|passcode|pin|credentials)\b", "Password / Login Credential Demands"),
            (r"\b(?:two-factor|2fa|mfa|one-time|otp|security)\s+(?:code|passcode|token)\b", "Authentication Token / OTP Solicitation"),
            (r"\b(?:secret\s+recovery\s+phrase|seed\s+phrase|private\s+key)\b", "Cryptographic Seed Phrase Demands"),
            (r"\bverify\s+(?:your\s+)?(?:account|identity|login|profile)\b", "Account Verification Challenge"),
            (r"\b(?:re-enter|confirm)\s+(?:your\s+)?(?:credit\s+card|bank\s+account|ssn|social\s+security)\b", "Sensitive PII / Financial Solicitation"),
        ]
        found_credentials = []
        for pat, desc in credential_patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                found_credentials.append((desc, m.group(0)[:60]))
                break  # Deduplicate: capture single primary credential finding

        if found_credentials:
            self.indicator_categories.add("credential_harvesting")
            self.indicators.append(
                FileIndicatorItem(
                    category="Credential Theft",
                    severity="HIGH",
                    name=f"Credential Solicitation: {found_credentials[0][0]}",
                    explanation=f"Text prompts the recipient to divulge or verify sensitive credentials ({found_credentials[0][0]}).",
                    evidence=f"Evidence: '{found_credentials[0][1]}'",
                    detection_method="Credential Demand Heuristic",
                    score_impact=22,
                )
            )

        # 6. Comprehensive static embedded URL inspection
        all_urls = re.findall(r'https?://[^\s<>"\'()]+', text, re.IGNORECASE)
        self.format_metadata["extracted_urls_count"] = len(all_urls)

        found_url_issues = []
        for u in all_urls:
            u_clean = u.rstrip(".,;!?:")
            # a) Raw IP-based destination
            if re.search(r'https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)', u_clean):
                found_url_issues.append((
                    "Raw IP-Based Destination Link",
                    "Embedded link points directly to a numeric IP address rather than a verified domain name. Commonly deployed in adversary-hosted phishing portals.",
                    u_clean[:60],
                    "HIGH",
                    22
                ))
                break
            # b) Insecure HTTP authentication / credential gateway link
            if u_clean.lower().startswith("http://") and any(kw in u_clean.lower() for kw in ["/login", "/verify", "/signin", "/auth", "/account", "/credential", "/banking", "/wallet"]):
                found_url_issues.append((
                    "Insecure HTTP Authentication Gateway Link",
                    "Embedded link directs authentication or verification actions over plaintext HTTP without transport encryption.",
                    u_clean[:60],
                    "HIGH",
                    20
                ))
                break
            # c) Disposable or high-risk TLD
            if re.search(r'\.(?:xyz|top|click|buzz|rest|stream|link|work)(?:/|$)', u_clean, re.IGNORECASE):
                found_url_issues.append((
                    "High-Risk Disposable Top-Level Domain (TLD)",
                    "Link destination utilizes a low-reputation top-level domain frequently associated with disposable phishing campaigns.",
                    u_clean[:60],
                    "MEDIUM",
                    16
                ))
                break

        if found_url_issues:
            name, explanation, evidence, severity, impact = found_url_issues[0]
            self.indicator_categories.add("suspicious_urls")
            self.indicators.append(
                FileIndicatorItem(
                    category="Hyperlinks & Relationships",
                    severity=severity,
                    name=name,
                    explanation=explanation,
                    evidence=f"URL: '{evidence}'",
                    detection_method="Static Embedded URL Scanner",
                    score_impact=impact,
                )
            )

    def _analyze_image(self):
        """Inspect PNG and JPEG files for trailing payloads, dimension anomalies, and metadata."""
        data = self.file_bytes
        try:
            img = Image.open(io.BytesIO(data))
            img.load()
            self.format_metadata["width"] = img.width
            self.format_metadata["height"] = img.height
            self.format_metadata["dimensions"] = f"{img.width}x{img.height}"
            self.format_metadata["color_mode"] = img.mode
            self.format_metadata["image_format"] = img.format

            # Check EXIF
            exif_data = img.getexif()
            if exif_data and len(exif_data) > 0:
                self.format_metadata["exif_entries_count"] = len(exif_data)
            else:
                self.format_metadata["exif_entries_count"] = 0
                self.format_metadata["exif_status"] = "Not available"
        except Exception as e:
            self.extraction_status = "Extraction failed"
            self.indicator_categories.add("corrupted_image")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="HIGH",
                    name="Corrupted or Malformed Image Data",
                    explanation=f"Image decoding failed: {str(e)}. File may be truncated or crafted to exploit decoder libraries.",
                    evidence=str(e),
                    detection_method="Pillow Image Stream Validator",
                    score_impact=20,
                )
            )
            return

        # Check for trailing appended payload data
        if self.detected_format == "PNG":
            iend_pos = data.find(b"IEND")
            if iend_pos != -1:
                # IEND chunk length is 4 bytes 'IEND' + 4 bytes CRC = 8 bytes
                trailing_offset = iend_pos + 8
                if len(data) > trailing_offset + 32:
                    trailing_len = len(data) - trailing_offset
                    self.format_metadata["trailing_bytes_count"] = trailing_len
                    self.indicator_categories.add("trailing_payload")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Structural Anomaly",
                            severity="HIGH",
                            name="Unexpected Trailing Data After PNG IEND Chunk",
                            explanation=f"Found {trailing_len} bytes appended after the official PNG IEND marker. Trailing data is frequently used in steganography or polyglot files to hide secondary payloads.",
                            evidence=f"Found {trailing_len} trailing bytes starting at offset {trailing_offset}",
                            detection_method="PNG Chunk Boundary Validator",
                            score_impact=24,
                        )
                    )
        elif self.detected_format == "JPEG":
            eoi_pos = data.rfind(b"\xff\xd9")
            if eoi_pos != -1:
                trailing_offset = eoi_pos + 2
                if len(data) > trailing_offset + 32:
                    trailing_len = len(data) - trailing_offset
                    self.format_metadata["trailing_bytes_count"] = trailing_len
                    self.indicator_categories.add("trailing_payload")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Structural Anomaly",
                            severity="HIGH",
                            name="Unexpected Trailing Data After JPEG EOI Marker",
                            explanation=f"Found {trailing_len} bytes appended after the JPEG End-Of-Image (\\xFF\\xD9) marker.",
                            evidence=f"Found {trailing_len} trailing bytes starting at offset {trailing_offset}",
                            detection_method="JPEG Marker Boundary Validator",
                            score_impact=24,
                        )
                    )

    def _analyze_zip(self):
        """Inspect ZIP archive metadata, entries, compression ratios, and path traversal without extraction."""
        try:
            with zipfile.ZipFile(io.BytesIO(self.file_bytes), "r") as zf:
                infolist = zf.infolist()
                self.format_metadata["entry_count"] = len(infolist)

                # 1. Entry count limit (DoS protection)
                if len(infolist) > MAX_ZIP_ENTRIES:
                    self.indicator_categories.add("excessive_entries")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Archive Risk",
                            severity="HIGH",
                            name=f"Excessive Archive Entry Count ({len(infolist)} entries)",
                            explanation=f"Archive contains {len(infolist)} files, exceeding standard threshold ({MAX_ZIP_ENTRIES}). May represent a denial-of-service compression lure.",
                            evidence=f"Count: {len(infolist)} files",
                            detection_method="ZIP Central Directory Traversal",
                            score_impact=20,
                        )
                    )

                # 2. Decompression ratio & size limits (Zip bomb protection)
                total_uncompressed = sum(info.file_size for info in infolist)
                self.format_metadata["total_uncompressed_bytes"] = total_uncompressed
                self.format_metadata["total_uncompressed_formatted"] = format_file_size(total_uncompressed)
                ratio = total_uncompressed / max(self.file_size, 1)
                self.format_metadata["compression_ratio"] = f"{ratio:.1f}:1"

                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES or ratio > MAX_COMPRESSION_RATIO:
                    self.indicator_categories.add("zip_bomb")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Archive Risk",
                            severity="CRITICAL",
                            name="Potential Decompression Bomb (High Expansion Ratio)",
                            explanation=f"Archive expands from {format_file_size(self.file_size)} to {format_file_size(total_uncompressed)} (ratio {ratio:.1f}:1). Decompressing this container risks storage exhaustion or denial of service.",
                            evidence=f"Compressed: {format_file_size(self.file_size)} -> Uncompressed: {format_file_size(total_uncompressed)}",
                            detection_method="ZIP Central Directory Decompression Calculator",
                            score_impact=35,
                        )
                    )

                # 3. Path traversal entries (../, absolute paths)
                traversal_entries = []
                executable_entries = []
                double_extension_entries = []
                nested_archives = []
                encrypted_entries = []
                seen_names = set()
                duplicate_names = []

                for info in infolist:
                    name = info.filename
                    # Path traversal
                    if ".." in name or name.startswith(("/", "\\")) or re.match(r'^[a-zA-Z]:', name):
                        traversal_entries.append(name)

                    # Duplicate check
                    if name in seen_names:
                        duplicate_names.append(name)
                    seen_names.add(name)

                    # Encrypted entries
                    if info.flag_bits & 0x1:
                        encrypted_entries.append(name)

                    # Check entry extensions
                    _, entry_ext = os.path.splitext(name.lower())
                    if entry_ext in EXECUTABLE_EXTENSIONS:
                        executable_entries.append(name)

                    # Double extensions: e.g. Invoice.pdf.exe
                    parts = name.split(".")
                    if len(parts) >= 3:
                        penultimate_ext = f".{parts[-2].lower()}"
                        if penultimate_ext in {".pdf", ".docx", ".xlsx", ".jpg", ".png", ".txt"} and entry_ext in EXECUTABLE_EXTENSIONS:
                            double_extension_entries.append(name)

                    # Nested archives
                    if entry_ext in ARCHIVE_EXTENSIONS:
                        nested_archives.append(name)

                # Record indicators
                if traversal_entries:
                    self.indicator_categories.add("path_traversal")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Archive Risk",
                            severity="CRITICAL",
                            name="Path Traversal Entry Detected in Archive (Zip Slip)",
                            explanation="Archive contains file entries referencing relative path sequences ('../' or absolute roots). Extracting this archive risks overwriting sensitive system files.",
                            evidence=f"Entry: '{traversal_entries[0][:60]}'",
                            detection_method="ZIP Filename Path Inspector",
                            score_impact=35,
                        )
                    )

                if double_extension_entries:
                    self.indicator_categories.add("double_extension")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Executable Code",
                            severity="CRITICAL",
                            name="Deceptive Double File Extension Inside Archive",
                            explanation="Archive contains files using double extensions (e.g., .pdf.exe). Designed to trick users into executing binaries disguised as documents.",
                            evidence=f"File: '{double_extension_entries[0]}'",
                            detection_method="ZIP Filename Suffix Analyzer",
                            score_impact=35,
                        )
                    )
                elif executable_entries:
                    self.indicator_categories.add("executable_in_archive")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Executable Code",
                            severity="CRITICAL",
                            name="Executable Binary or Script Inside Archive",
                            explanation=f"Archive packages executable binaries or scripts ({len(executable_entries)} executable file(s)). Common malware delivery mechanism.",
                            evidence=", ".join(executable_entries[:3]),
                            detection_method="ZIP Content Suffix Scanner",
                            score_impact=30,
                        )
                    )

                if nested_archives:
                    self.indicator_categories.add("nested_archive")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Archive Risk",
                            severity="MEDIUM",
                            name="Nested Compressed Archive Detected",
                            explanation=f"Archive contains nested archive files ({len(nested_archives)} nested archives). Multi-layer compression is commonly used to evade perimeter scanning.",
                            evidence=", ".join(nested_archives[:3]),
                            detection_method="ZIP Content Suffix Scanner",
                            score_impact=12,
                        )
                    )

                if encrypted_entries:
                    self.indicator_categories.add("encrypted_archive")
                    self.indicators.append(
                        FileIndicatorItem(
                            category="Packaging & Signature",
                            severity="MEDIUM",
                            name="Encrypted / Password-Protected Archive Entries",
                            explanation=f"Archive contains {len(encrypted_entries)} password-protected file entries.",
                            evidence=", ".join(encrypted_entries[:3]),
                            detection_method="ZIP Entry Flag Bit Inspector",
                            score_impact=15,
                        )
                    )

        except zipfile.BadZipFile:
            self.extraction_status = "Extraction failed"
            self.indicator_categories.add("corrupted_archive")
            self.indicators.append(
                FileIndicatorItem(
                    category="Structural Anomaly",
                    severity="HIGH",
                    name="Corrupted or Malformed ZIP Archive",
                    explanation="Archive header cannot be read as a valid ZIP container.",
                    evidence="zipfile.BadZipFile: File is not a zip file",
                    detection_method="ZIP Archive Validator",
                    score_impact=20,
                )
            )

    def _calculate_risk_and_verdict(self):
        """Compute transparent 0-100 risk score and classify verdict without fabricating malware claims."""
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for ind in self.indicators:
            severity_counts[ind.severity] = severity_counts.get(ind.severity, 0) + 1

        num_categories = len(self.indicator_categories)
        raw_score = sum(ind.score_impact for ind in self.indicators)

        # Rule 1: Zero indicators -> Clean baseline
        if num_categories == 0:
            self.risk_score = 0
            self.risk_level = "Low"
            self.verdict = "No suspicious indicators detected"
            self.confidence = "High"
            self.threat_category = "Standard Document / Media Structure"
            self.detailed_verdict = (
                f"Static inspection of '{self.filename}' detected no embedded scripts, macro streams, "
                "formula injection vectors, or packaging anomalies. The file conforms to standard format specifications."
            )
            return

        # Rule 2: Only LOW / INFO indicators
        if severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0 and severity_counts["MEDIUM"] == 0:
            self.risk_score = min(raw_score, 18)
            self.risk_level = "Low"
            self.verdict = "No suspicious indicators detected"
            self.confidence = "Moderate"
            self.threat_category = "Low-Risk File Structure"
            self.detailed_verdict = (
                "Minor informational or low-severity structural traits were detected (such as standard encrypted objects or hidden sheets) "
                "without corroborating threat indicators. Assessed as low risk under false-positive protection policies."
            )
            return

        # Rule 3: CRITICAL indicator present
        if severity_counts["CRITICAL"] > 0:
            self.risk_score = min(max(raw_score, 78), 96)
            self.risk_level = "Critical"
            self.verdict = "High-risk structural indicators detected"
            self.confidence = "High"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Critical structural risk signals detected ({self.indicators[0].name}). "
                "The file utilizes high-risk mechanisms (such as executable code, DDE formula injection, or path traversal) "
                "commonly associated with malicious staging payloads."
            )
            return

        # Rule 4: Multi-factor convergence with HIGH severity indicators
        if severity_counts["HIGH"] >= 2 or (severity_counts["HIGH"] >= 1 and num_categories >= 2):
            self.risk_score = min(max(raw_score + (num_categories - 1) * 6, 52), 74)
            self.risk_level = "High"
            self.verdict = "High-risk structural indicators detected"
            self.confidence = "High"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Multiple corroborating threat indicators detected across {num_categories} structural categories. "
                "File structure exhibits anomalous indicators that warrant defensive isolation."
            )
            return

        # Rule 5: Single HIGH indicator
        if severity_counts["HIGH"] == 1:
            self.risk_score = min(max(raw_score, 50), 65)
            self.risk_level = "High"
            self.verdict = "High-risk structural indicators detected"
            self.confidence = "Moderate"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Elevated structural risk detected ({[ind.name for ind in self.indicators if ind.severity == 'HIGH'][0]}). "
                "Heuristic findings recommend treating this file with high caution."
            )
            return

        # Rule 6: MEDIUM indicators only -> Moderate Risk (25-49)
        self.risk_score = min(max(raw_score, 28), 46)
        self.risk_level = "Moderate"
        self.verdict = "Suspicious indicators detected"
        self.confidence = "Moderate"
        self.threat_category = self._determine_category()
        self.detailed_verdict = (
            f"Suspicious structural traits observed ({len(self.indicators)} finding(s)). "
            "Exhibits non-standard properties (such as macro code in .docm, external relationships, or encrypted streams) "
            "that require verification before opening."
        )

    def _determine_category(self) -> str:
        """Assign primary descriptive threat category."""
        if "csv_injection" in self.indicator_categories or "formula_injection" in self.indicator_categories:
            return "Formula Injection / DDE Exploit"
        if "disguised_macro" in self.indicator_categories or "template_injection" in self.indicator_categories:
            return "Malicious Macro / Template Injection"
        if "double_extension" in self.indicator_categories or "executable_in_archive" in self.indicator_categories:
            return "Executable Payload Delivery"
        if "path_traversal" in self.indicator_categories:
            return "Path Traversal (Zip Slip)"
        if "zip_bomb" in self.indicator_categories:
            return "Decompression Resource Exhaustion"
        if "launch_action" in self.indicator_categories:
            return "PDF Execution Action (/Launch)"
        if "trailing_payload" in self.indicator_categories:
            return "Steganographic Trailing Data"
        if "signature_mismatch" in self.indicator_categories:
            return "File Extension Masquerading"
        if "embedded_objects" in self.indicator_categories or "embedded_files" in self.indicator_categories:
            return "Embedded Package / OLE Container"
        if "macro_enabled" in self.indicator_categories:
            return "Macro-Enabled Office Document"
        if "pdf_javascript" in self.indicator_categories:
            return "Interactive PDF Scripting"
        if "credential_harvesting" in self.indicator_categories:
            return "Credential Harvesting & Authentication Theft"
        if "social_engineering" in self.indicator_categories:
            return "Social Engineering & Coercive Lure"
        if "suspicious_urls" in self.indicator_categories:
            return "Deceptive Phishing Destination Links"
        return "Suspicious File Structure"

    def _generate_recommendations(self):
        """Compile actionable defensive recommendations and static limitations."""
        self.limitations = [
            "🛡️ Analysis is strictly static: files are never executed, macros are not interpreted, and scripts are not run.",
            "🔒 Antivirus signature scanning is not performed; static structural analysis evaluates format indicators and anomalies.",
            "👁️ Sophisticated adversaries can craft zero-day exploits within standard document syntax without anomalous structural tokens.",
            "⚠️ A verdict of 'No suspicious indicators detected' does not guarantee the file is completely safe or free of targeted vulnerabilities."
        ]

        if self.risk_level in ("Critical", "High"):
            self.recommendations = [
                "🛑 Do NOT open, extract, or enable macros in this file on production workstations.",
                "🚫 Quarantine this file across mail gateways, collaboration channels, and endpoint storage.",
                "🛡️ Submit the file SHA-256 hash to your organization's SOC blocklist and EDR monitoring.",
                "🔍 If opened, isolate the workstation and inspect host process telemetry for child command launches.",
                "🔄 Verify the authenticity of the sender via an out-of-band communication channel."
            ]
        elif self.risk_level == "Moderate":
            self.recommendations = [
                "⚠️ Exercise caution: Inspect the file in an isolated virtualized sandbox or view-only reader.",
                "🔍 Confirm whether the sender intended to transmit macro-enabled or externally linked content.",
                "🛡️ Keep Office Protected View enabled and refuse macro execution prompts.",
                "📩 Forward the file to your corporate security team if unsolicited."
            ]
        else:
            self.recommendations = [
                "✅ The file exhibits standard structural properties with no anomalous execution vectors detected.",
                "👁️ Always verify sender identity and context before opening files received via email or web downloads.",
                "🛡️ Ensure endpoint protections and application security patching remain up to date."
            ]

def analyze_file_content(file_bytes: bytes, filename: str) -> Dict[str, Any]:
    """Public entry point for defensive static file analysis."""
    engine = FileAnalyzerEngine(file_bytes, filename)
    return engine.execute_analysis()
