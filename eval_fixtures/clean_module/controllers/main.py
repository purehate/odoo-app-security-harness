from odoo import http
from odoo.http import request


class CleanController(http.Controller):
    """Authenticated, read-only, CSRF-protected route."""

    @http.route(
        "/clean/records",
        type="http",
        auth="user",
        methods=["GET"],
        csrf=True,
        website=True,
    )
    def list_records(self, **kwargs):
        records = request.env["clean.record"].search(
            [("company_id", "=", request.env.company.id)]
        )
        return request.make_response(
            "\n".join(record.name for record in records),
            headers=[("Content-Type", "text/plain; charset=utf-8")],
        )
