# CS456 Audit of The Gnomes' Inventory Tracker

Target repo: https://github.com/ScottHendren5076/CS456-Mini-Group-Project-2

## How to run our tests

1. Clone the target repo and start it: `./setup.sh` (macOS/Linux) or `setup.ps1` (Windows)
2. Each person's folder has their own script/commands. For Person A:
   `venv\Scripts\python test_person_a.py` (run from inside a running copy of the target repo, with the server started)
3. For Person B: `venv\Scripts\python test_person_b.py` (Windows) or `venv/bin/python test_person_b.py` (macOS/Linux), run from inside the cloned target repo, giving the path to the script in `person_b/`. No need to start the server first: the script starts its own temporary copies on ports 8101 and 8102 with temporary databases. It takes about 4 minutes (set `POLL_ROUNDS=4` for a quick run). Needs `requests` installed in the venv. 
 

