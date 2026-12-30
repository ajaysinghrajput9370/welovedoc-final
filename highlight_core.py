"""PF aur ESIC highlighter ka common code."""
import os
import re
import uuid

import fitz  # PyMuPDF
import pandas as pd


def normalize(value):
    return re.sub(r"\s+", "", str(value)).lower()


def _clean(value):
    value = str(value).strip()
    return value[:-2] if re.fullmatch(r"\d+\.0", value) else value


def read_values(excel_path=None, pasted=""):
    """Excel ke pehle column aur paste kiye numbers, bina duplicate."""
    values = []
    if excel_path:
        reader = pd.read_csv if excel_path.lower().endswith(".csv") else pd.read_excel
        df = reader(excel_path, header=None, dtype=str)
        values += df[0].dropna().tolist()
    values += re.split(r"[\s,;|]+", pasted or "")
    unique = {}
    for v in map(_clean, values):
        if v:
            unique.setdefault(normalize(v), v)
    return unique


def _same_row(a, b):
    overlap = min(a.y1, b.y1) - max(a.y0, b.y0)
    return overlap > 0.5 * min(a.height, b.height)


def highlight(pdf_path, values, prefix, title, output_folder="results"):
    """Matched numbers ki poori row highlight karta hai."""
    os.makedirs(output_folder, exist_ok=True)
    pdf_doc = fitz.open(pdf_path)
    matched_pages, found = [], set()

    for page_num in range(len(pdf_doc)):
        page = pdf_doc[page_num]
        words = page.get_text("words")
        # Rotated page par bhi row wahi ho jo screen par dikhti hai
        rects = [fitz.Rect(w[:4]) * page.rotation_matrix for w in words]
        rows = []
        for word, rect in zip(words, rects):
            key = normalize(word[4])
            if key not in values:
                continue
            found.add(key)
            if any(_same_row(rect, done) for done in rows):
                continue
            row = fitz.Rect(rect)
            for other in rects:
                if _same_row(rect, other):
                    row |= other
            rows.append(row)

        for row in rows:
            page.add_highlight_annot(row.quad * page.derotation_matrix)

        title_hits = page.search_for(title)
        for hit in title_hits:
            page.add_highlight_annot(hit)

        if rows or title_hits:
            matched_pages.append(page_num)

    pdf_path_out = None
    if matched_pages:
        new_pdf = fitz.open()
        for num in matched_pages:
            new_pdf.insert_pdf(pdf_doc, from_page=num, to_page=num)
        pdf_path_out = os.path.join(output_folder, f"{prefix}_highlighted_{uuid.uuid4().hex}.pdf")
        new_pdf.save(pdf_path_out)
        new_pdf.close()

    excel_out = None
    missing = [raw for key, raw in values.items() if key not in found]
    if missing:
        excel_out = os.path.join(output_folder, f"{prefix}_Data_Not_Found_{uuid.uuid4().hex}.xlsx")
        pd.DataFrame(missing).to_excel(excel_out, index=False, header=False)

    pdf_doc.close()
    return pdf_path_out, excel_out
