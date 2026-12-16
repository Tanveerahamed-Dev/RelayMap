"""The native shortcut delegates only to the explicitly selected local panel."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from relaymap.desktop import Desktop


class DesktopDiagnosticEntry(TestCase):
    def test_route_diagnostic_button_delegates_only_when_desktop_is_idle(self):
        root = object()
        app = SimpleNamespace(root=root,busy=False)
        with patch("relaymap.diagnostic_panel.open_reachability_diagnostic") as panel:
            Desktop.open_reachability_diagnostic(app)
            panel.assert_called_once_with(root)
            app.busy = True
            Desktop.open_reachability_diagnostic(app)
            panel.assert_called_once_with(root)
