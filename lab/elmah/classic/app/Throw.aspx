<%@ Page Language="C#" EnableSessionState="false" %>
<%-- Planted error (start.sh requests it from 127.0.0.1 with a cookie and query canary). --%>
<% throw new System.InvalidOperationException("CANARY-ELMAH-MESSAGE"); %>
