"""Small scripts mounted into the candidate executor and harness runner.

The files in this package are runtime assets rather than one-off experiment
launchers.  ``meter_client.py`` is the only executable exposed at the public
``/workspace/executable`` path; ``candidate_executor.py`` owns the private
broker sidecar, and ``candidate_launcher.py`` drops candidate privileges.
"""
