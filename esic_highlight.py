from highlight_core import highlight, read_values


def highlight_esic(pdf_path, excel_path=None, output_folder="results", pasted=""):
    values = read_values(excel_path, pasted)
    if not values:
        raise ValueError("Excel ya box mein koi number nahi mila")
    return highlight(pdf_path, values, "esic", "EMPLOYEES' STATE INSURANCE CORPORATION", output_folder)
