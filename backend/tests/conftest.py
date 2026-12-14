import os
import sys

# Let tests import the backend package as "agent.*", the same way app.py does.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
