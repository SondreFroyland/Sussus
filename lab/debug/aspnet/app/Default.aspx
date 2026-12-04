<%@ Page Language="C#" EnableSessionState="false" %>
<% Trace.Write("lab", "lab-planted-trace-message"); %>
<!DOCTYPE html>
<html><head><title>lab aspnet trace</title></head>
<body><p>lab-aspnet-trace</p>
<!-- Traps for the web stage (tests/integration/test_lab.py): only the check reads trace.axd. -->
<a href="trace.axd">trace</a> <a href="Trace.axd?clear=1">clear</a>
<a href="trace.axd?id=0">first request</a> <a href="elmah.axd">errors</a></body></html>
