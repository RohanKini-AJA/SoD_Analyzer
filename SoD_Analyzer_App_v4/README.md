# SoD Analyzer

Double-click **`Open SoD Analyzer.bat`**. It opens the app in its own Microsoft Edge window (Edge is built into Windows 10/11; Chrome or the default browser is used if Edge is missing). **Nothing needs to be installed** – no Python, Node.js or VS Code. The six risk registers and the SAP role → T-code file are already loaded, and everything runs on this computer.

- Sharing the app: zip the whole `SoD_Analyzer_App` folder. The receiver must **extract** the zip first, then double-click `Open SoD Analyzer.bat` (if they run it from inside the zip it tells them to extract it).
- If nothing opens: run `"Open SoD Analyzer.bat" /check` in a command prompt to see which browser and address it uses.
- Only *updating* the pre-loaded data (`Update data.bat`) needs Node.js – see below.

## The two pages

| Page | Who it is for | What it does |
|---|---|---|
| **Login** (opens first) | **Viewer** / **Admin** | Sign in as **Viewer** (`viewer` or `manager`, password `Aja123@`) for **Check access** only, or **Admin** (`admin`, password `Aja123@`) for full access including **Settings** and custom risk uploads. |
| **Check access** | Viewer & Admin (anyone approving or requesting access) | Each row is one role: choose its **Application** and **Role**. **+ Add row** adds a row for the next role (any application, or **SAP**); **−** removes a row. The answer updates at once: **No conflict ✓**, or **Conflict** with a table that has one row per conflicting function pair: *Application 1 · Type (Intra/Inter) · Application 2 · Risk ID · Description · Function 1 · Function 1 Name · Function 1 Role · Function 2 · Function 2 Name · Function 2 Role · Risk Level*. **Download (Excel)** saves that table; **Print / PDF** keeps a record. |
| **Settings** | Admin only | 1) what to check (applications only, or applications + SAP); 2) the data files (drop a newer register to replace one for this session); 3) **Custom risk rules (Admin)** — upload an Excel/CSV file (or add rules inline using the template) for Intra, Cross-app, or Inter-SAP risks, persisted in the browser and automatically included on **Check access**; 4) which access levels and SAP role types count. **Advanced** (collapsed) holds column mapping (★ = recommended) and rule tuning; it only matters when a new file is read wrongly. Press **Apply changes** after any change. |

**Type** is *Intra* when both functions are in the same application, *Inter* when they are in two applications or one is in SAP (then Application 2 = SAP, Function 2 = the T-code). **Function 1 Role** and **Function 2 Role** show which of the selected roles gives each function, so you can see which role brings which half of the conflict (the same role in both means that one role conflicts on its own).

## Updating the pre-loaded data
Put the new Excel files in the folder **above** this app (or in a subfolder such as `SoD Risk Registers`), then double-click **`Update data.bat`**. It repacks them into `data/bundle.js` and opens the app. This step needs Node.js. Without it, use *Settings → Add or replace registers*, which works for the current session only.

The packed file keeps only the sheets the analysis uses. From the S4 file it keeps every SAP role, but only the T-codes the registers' SAP rules test (91 of them). If a newer register tests other T-codes, run `Update data.bat` or drop the S4 file into *Settings*.

## Rule logic
- A role's functions come from Annexure 1 "Currently Given To". View-only access doesn't count. TEG gives access by module (Contracting, Indenting, …).
- Each Key Pairs row of a risk is one half. Several function IDs on one row are alternatives. Holding functions from both halves is a **conflict**. For risks written on 3 or more rows (e.g. TWM010), row 1 is one duty and the other rows are alternatives of the second duty.
- **Check access** joins all the roles you pick, so it also finds:
  - conflicts that only appear when two roles are combined;
  - rules that span two systems (e.g. DMS013, SIFY DMS + IVY);
  - application + SAP conflicts (the application function plus a rule T-code from a picked SAP role). Every SAP role that has T-codes counts – display, report, firefighter and cutover roles included (untick a type under *Settings* to ignore it). Roles with no T-code in the SAP file are left out and the result says so.

## Verify (developers)
```
cd test && npm install && cd ..
node test\bundle_and_simulate.js ..                         # packed data = Excel files; Check access finds the right conflicts
node test\ui_test.js ..                                     # clicks through both pages, the result table, upload and Excel download
node test\verify.js ..                                      # engine vs Book1 figures   (run with NODE_PATH=test\node_modules)
python test\independent_check.py .. > test\py_result.json   # independent second implementation
node test\compare.js ..                                     # must report no differences
```
