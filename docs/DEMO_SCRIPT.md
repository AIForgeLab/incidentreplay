# 3-minute demo script
Start: `cd backend && uvicorn app.main:app --port 8000`, open http://localhost:8000.

1. **0:00 Landing page.** Read the one-line pitch, then click *Try demo case*. (Synthetic phishing-to-persistence scenario, about 2,000 events.)
2. **0:20 Overview.** 5 findings, ATT&CK coverage strip lit for Initial Access, Execution, Persistence, Credential Access, C2.
3. **0:40 Evidence.** Show the SHA-256 recorded on arrival: originals are never modified.
4. **0:55 Detections.** Open the critical LSASS finding; point at the `E2323` citation chip, click it to see the raw event. Accept it. Show the attack chain stepper.
5. **1:30 Attack Story.** Point out the banner: built-in narrative engine, no API key, nothing leaves the machine. Point out "11/11 claims verified", Fact vs Inference labels, and reject one claim.
6. **2:00 Copilot.** Click "Which account was compromised?". Citations are verified exactly like the story.
7. **2:20 Replay view.** Three panes: click a citation in the middle and the raw event appears on the left; the report previews on the right.
8. **2:40 Report.** Generate an executive PDF (DRAFT watermark), approve it, download the approved copy (watermark gone, approver named).
9. **2:55 Close.** "Rules decide, the engine explains, the analyst approves, and code checks the citations, all offline."
