The following script can be run after importing the data -- these scripts will do this for you: https://github.com/muchdogesec/stix2arango/blob/main/utilities/README.md

Make sure the versions imported, match those in the searches below.

```shell
pip3 install python-arango
```

```shell
python3 includes/lookups/_generate_lookups.py
```

## Retired Enterprise ATT&CK IDs

The Enterprise v18.0 redirect map comes from the [MITRE ATT&CK v18.0 Enterprise STIX bundle](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-18.0.json)
with SHA-256 `ff94838b09edfe7d59eec1cd7af0a1e229c4bc0ae0bdfa98ad170aeec9c3e272`.
When updating the catalog, select revoked attack patterns with exactly one
active `revoked-by` relationship to a distinct, active attack pattern in the
same Enterprise bundle. Use each object's `mitre-attack` external ID. Include
only sources absent from the exact lookup and successors present in it. Skip
missing, ambiguous, revoked, or deprecated successors. Write the mapping sorted
by source ID. Keep it on the same catalog version as the exact lookup.
