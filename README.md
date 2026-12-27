# Secure Coding Assistant

A local web application that analyses Python, JavaScript and C/C++ source code for 15 vulnerability types, explains the risk and attack scenario, and suggests a secure fix.

## Run (Python 3.9+)
Windows:

    py -m venv venv
    venv\Scripts\python -m pip install -r requirements.txt
    venv\Scripts\python app.py

macOS / Linux:

    python3 -m venv venv
    venv/bin/python -m pip install -r requirements.txt
    venv/bin/python app.py

Open http://127.0.0.1:5000

## Test
    python -m unittest discover tests

## Demo
1. Pick any of the 15 samples in the Demo sample menu and show the finding in `samples/vulnerable`.
2. Switch to Fixed and show the corrected file scans clean.
3. Upload a single source file and confirm its real file name and line number in the findings and downloaded report.
4. Type code in the editor to show real-time detection (bonus).
5. Apply a quick fix, upload a zipped project and download the report.

## Features
- Live scanning while you type (500 ms after you stop), with findings marked in the line gutter.
- Security score and grade, severity filters, downloadable HTML report.
- Each finding: why it is dangerous, pentester view, data flow (Python), before/after example, one-click quick fix.
- 15 demo samples (one per supported vulnerability type) with a Vulnerable / Fixed switch.
- Upload single files, a .zip, or a whole project folder; real file names are preserved.
- Python source is parsed with `ast` and never executed; the server binds to localhost.

## Documentation
- Technical report: `docs/Secure_Coding_Assistant_Report.docx`
- Presentation: `docs/Secure_Coding_Assistant_Presentation.pptx`
- Project brief: `docs/CSC412-SoftwareSecurity-Project.pdf`
