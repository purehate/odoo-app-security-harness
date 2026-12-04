from odoo import api, fields, models

# Domain kept at module scope, as modules commonly do: the company filter is
# inside the constant, not at the call site.
_CURRENT_RECORD_DOMAIN = [
    ("active", "=", True),
    ("company_id", "in", "allowed_company_ids"),
]


class CleanRecord(models.Model):
    """Company-scoped record with no privileged operations."""

    _name = "clean.record"
    _description = "Clean Eval Record"
    _check_company_auto = True

    name = fields.Char(required=True)
    company_id = fields.Many2one(
        "res.company",
        required=True,
        default=lambda self: self.env.company,
        index=True,
    )
    active = fields.Boolean(default=True)

    @api.model_create_multi
    def create(self, vals_list):
        return super().create(vals_list)

    def action_archive(self):
        self.write({"active": False})

    def action_mark_seen(self):
        """Benign action reachable by any user with access to the record."""
        self.write({"name": self.name})

    def _archived_records(self):
        """Archived rows are included deliberately when reconciling history."""
        return (
            self.with_context(active_test=False)
            .search([("company_id", "in", self.env.companies.ids)])
        )

    def _company_records_named(self, name):
        """Elevated search, explicitly bounded to the caller's companies."""
        return (
            self.env["clean.record"]
            .sudo()
            .search(
                [
                    ("name", "=", name),
                    ("company_id", "in", self.env.companies.ids),
                ]
            )
        )

    def _current_records(self):
        """Elevated search bounded by a module-level domain constant."""
        return self.env["clean.record"].sudo().search(_CURRENT_RECORD_DOMAIN)

    def _bulk_expire(self, cutoff):
        """Raw SQL write that stays inside the caller's company."""
        self.env.cr.execute(
            "UPDATE clean_record SET active = false "
            "WHERE company_id = %s AND write_date < %s",
            (self.env.company.id, cutoff),
        )
