from odoo import api, fields, models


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
