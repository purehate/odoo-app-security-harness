from odoo import SUPERUSER_ID, api


def migrate(cr, version):
    """Upgrade step: elevated search with no request context and no company scope.

    Migration code runs once during module upgrade, outside any user request, so
    an unscoped elevated search here is not reachable cross-company access.
    """
    env = api.Environment(cr, SUPERUSER_ID, {})
    env["clean.record"].sudo().search([("active", "=", True)])
