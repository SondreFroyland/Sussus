<%@ Page Language="C#" EnableSessionState="false" %>
<%-- Planted error: winlab.py requests it from inside the container (curl.exe to
     localhost) with a cookie and a query canary. Never requested by the scanner. --%>
<% throw new System.InvalidOperationException("CANARY-ELMAH-MESSAGE"); %>
