#!/usr/bin/env python3
"""Build adjudication_form.xlsx (fill-in table) from adjudication_candidates.csv.

Run AFTER export_adjudication_package.py (which wipes its output dir):
    python3 make_adjudication_form.py [PACKAGE_DIR]
Needs openpyxl (use a venv if the system python is PEP-668 locked).
"""
import csv, os
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.comments import Comment

import sys
PKG = sys.argv[1] if len(sys.argv) > 1 else "/root/usenix-firmfuzz-paper/experiment_SP/adjudication_package"
rows = list(csv.DictReader(open(os.path.join(PKG, "adjudication_candidates.csv"))))

def short_site(s):
    if not s: return ""
    s = s.split(" in ")[-1] if " in " in s else s
    # keep "func .../file.c:line" -> "func file.c:line"
    parts = s.split()
    out = []
    for p in parts:
        out.append(os.path.basename(p) if "/" in p else p)
    return " ".join(out)[:70]

# sort: firmware, then kind, then contract
order = {"memory_crash":0,"hook_signal":1,"oom":2,"resource":3}
rows.sort(key=lambda r:(r["firmware"], order.get(r["candidate_kind"],9), r["contract_id"]))

ARIAL = "Arial"
HDR_FILL = PatternFill("solid", fgColor="1F3864")
EVID_FILL = PatternFill("solid", fgColor="E8EDF4")   # light blue-gray = read-only evidence
FILL_FILL = PatternFill("solid", fgColor="FFF2CC")   # yellow = fill these in
EX_FILL   = PatternFill("solid", fgColor="E2EFDA")   # green = example
thin = Side(style="thin", color="BFBFBF")
BORDER = Border(left=thin,right=thin,top=thin,bottom=thin)

wb = Workbook()

# ---------------- Instructions sheet ----------------
ins = wb.active; ins.title = "Instructions"
ins.sheet_view.showGridLines = False
def put(cell,val,bold=False,size=11,color="000000",wrap=True):
    c=ins[cell]; c.value=val; c.font=Font(name=ARIAL,bold=bold,size=size,color=color)
    c.alignment=Alignment(wrap_text=wrap,vertical="top")
ins.column_dimensions["A"].width=3
ins.column_dimensions["B"].width=26
ins.column_dimensions["C"].width=95
put("B2","FirmPact — Crash Adjudication Form",bold=True,size=16,color="1F3864")
put("C2","")
put("B4","How to use",bold=True,size=12)
put("C4","Go to the 'Adjudication' tab. One row per crash candidate (130 total). "
        "Gray columns are AUTO-FILLED evidence — read only. Fill only the YELLOW columns. "
        "Evidence files for each row are under:  <firmware>/contracts/<contract_id>/  "
        "(crash_report.json, trigger_input.bin, integration_source.c, fuzzer_driver.c, spsc.json, adjudication.md). "
        "Firmware reverse-engineering context is under:  <firmware>/export_for_ai/  and  <firmware>/target_binary/.")
put("B6","Two-gate rule",bold=True,size=12)
put("C6","A candidate = CONFIRMED only if BOTH gates pass. Gate A (the bug exists) is already "
        "satisfied for every row in this form. Your job is Gate B:")
put("C7","• B1_reachable  — does a real caller/dispatch chain reach the entry function from a network input? "
        "(check export_for_ai/function_index.txt 'Called by', pointers.txt for a function-pointer/dynamic-symbol "
        "slot, and whether a dispatcher such as a plugin hook / dlsym reaches it)")
put("C8","• B2_controlled — is the trigger-critical argument attacker-derived, or a fixed constant? "
        "(trace the real call-site expression in callsite_evidence/ or the plugin .so; watch for caller-side integer underflow)")
put("B10","Verdict matrix",bold=True,size=12)
put("C10","A & B1=yes & B2=yes  -> confirmed\n"
         "A & B1=yes & B2=no   -> false_positive  (fp_cause: parameter not controllable)\n"
         "A & B1=no            -> non_vuln        (real bug but unreachable in this image)")
put("B12","Columns to fill (yellow)",bold=True,size=12)
put("C12","verdict:        confirmed | false_positive | non_vuln\n"
         "B1_reachable:   yes | no | unclear\n"
         "B2_controlled:  yes | no | unclear\n"
         "fp_cause:       contract_scope | host_model | other     (only if verdict=false_positive)\n"
         "cve_id:         matching public CVE id, or leave blank if it is a 0-day   (only if verdict=confirmed)\n"
         "finding_class:  command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf   (only if confirmed)\n"
         "reviewer / notes: free text")
put("B16","Example row",bold=True,size=12)
# mini example table
ex_hdr=["verdict","B1_reachable","B2_controlled","fp_cause","cve_id","finding_class","reviewer","notes"]
ex_val=["false_positive","yes","no","contract_scope","","","<your initials>","FORMAT ONLY (not a real verdict): one sentence on why, e.g. which caller/argument you traced"]
for i,(h,v) in enumerate(zip(ex_hdr,ex_val)):
    r=17+i
    put(f"B{r}",h,bold=True); ins[f"B{r}"].fill=EX_FILL; ins[f"B{r}"].border=BORDER
    put(f"C{r}",v); ins[f"C{r}"].fill=EX_FILL; ins[f"C{r}"].border=BORDER
put("B26","After adjudication",bold=True,size=12)
put("C26","Save/export the 'Adjudication' tab back to adjudication_candidates.csv (same column names), "
         "or hand this .xlsx back — then score_adjudication.py recomputes RQ3 (ACR/FPR) and RQ4 (findings/classes/CVE).")

# ---------------- Adjudication sheet ----------------
ws = wb.create_sheet("Adjudication")
evid_cols = [
    ("#","idx",5),
    ("firmware","firmware",16),
    ("contract_id","contract_id",22),
    ("kind","candidate_kind",13),
    ("sink_function","sink_function",16),
    ("failure_subtype","failure_subtype",22),
    ("signal_class","signal_class",15),
    ("crash_site (func file.c:line)","crash_site",34),
    ("input_influence","input_influence_status",14),
    ("argument_sample","argument_sample",26),
    ("trigger_hex (head)","trigger_hex_preview",30),
    ("evidence_dir","evidence_dir",34),
]
fill_cols = [
    ("verdict",18),("B1_reachable",13),("B2_controlled",13),("fp_cause",16),
    ("cve_id",16),("finding_class",20),("reviewer",12),("notes",40),
]
headers = [h for h,_,_ in evid_cols] + [h for h,_ in fill_cols]
ws.append(headers)
for ci,h in enumerate(headers,1):
    c=ws.cell(row=1,column=ci); c.font=Font(name=ARIAL,bold=True,color="FFFFFF",size=10)
    c.fill=HDR_FILL; c.alignment=Alignment(wrap_text=True,vertical="center",horizontal="center"); c.border=BORDER
ws.row_dimensions[1].height=30

n_evid=len(evid_cols)
for i,r in enumerate(rows,1):
    vals=[i]+[r.get(k,"") if k!="idx" else i for _,k,_ in evid_cols[1:]]
    vals=[i]+[ (short_site(r.get("crash_site","")) if k=="crash_site" else (r.get("trigger_hex_preview","")[:48] if k=="trigger_hex_preview" else r.get(k,""))) for _,k,_ in evid_cols[1:]]
    vals += [""]*len(fill_cols)
    ws.append(vals)
    rr=i+1
    for ci in range(1,len(headers)+1):
        c=ws.cell(row=rr,column=ci)
        c.font=Font(name=ARIAL,size=9)
        c.alignment=Alignment(wrap_text=True,vertical="top")
        c.border=BORDER
        c.fill = EVID_FILL if ci<=n_evid else FILL_FILL

# widths
for ci,(_,_,w) in enumerate(evid_cols,1):
    ws.column_dimensions[ws.cell(row=1,column=ci).column_letter].width=w
for j,(_,w) in enumerate(fill_cols):
    ws.column_dimensions[ws.cell(row=1,column=n_evid+1+j).column_letter].width=w

ws.freeze_panes="D2"   # keep #, firmware, contract visible
ws.auto_filter.ref=f"A1:{ws.cell(row=1,column=len(headers)).column_letter}1"

# data validations (dropdowns) on fill columns, rows 2..N+1
N=len(rows)+1
def col_letter(name):
    i=headers.index(name)+1
    return ws.cell(row=1,column=i).column_letter
def add_dv(name,options):
    dv=DataValidation(type="list",formula1='"%s"'%",".join(options),allow_blank=True,showDropDown=False)
    dv.error="Pick one of: "+", ".join(options); dv.errorTitle="Invalid value"
    ws.add_data_validation(dv)
    L=col_letter(name); dv.add(f"{L}2:{L}{N}")
add_dv("verdict",["confirmed","false_positive","non_vuln"])
add_dv("B1_reachable",["yes","no","unclear"])
add_dv("B2_controlled",["yes","no","unclear"])
add_dv("fp_cause",["contract_scope","host_model","other"])
add_dv("finding_class",["command_injection","path_traversal","stack_overflow","memory_corruption","format_string","ssrf"])

ws.cell(row=1,column=headers.index("verdict")+1).comment=Comment(
    "Fill verdict here. confirmed only if Gate B1 AND B2 both pass. See Instructions tab.","FirmPact")

out=os.path.join(PKG,"adjudication_form.xlsx")
wb.save(out)
print("wrote",out,"rows=",len(rows))
