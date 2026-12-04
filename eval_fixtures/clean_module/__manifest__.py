{
    "name": "Clean Eval Module",
    "version": "1.0.0",
    "license": "LGPL-3",
    "author": "Eval Harness",
    "category": "Hidden",
    "summary": "Known-good module used to grade false positives",
    "depends": ["base", "web"],
    "data": [
        "security/clean_security.xml",
        "security/ir.model.access.csv",
        "views/clean_record_views.xml",
    ],
    "installable": True,
    "application": False,
}
