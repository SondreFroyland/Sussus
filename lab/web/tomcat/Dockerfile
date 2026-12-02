# Tomcat with its stock welcome page (ROOT) and the Manager application.
# VARIANT=default: the Manager keeps its default RemoteAddrValve (localhost
# only) and has no users, so it must NOT be reported as an open admin
# interface. VARIANT=open: only the HTML Manager (/manager/html) is opened to
# everyone (valve removed, no auth-constraint on /html/*), to record what the
# real page looks like. The text, JMX and status interfaces stay protected.
# Lab only: an open Manager lets anyone deploy code into this container.
FROM tomcat:9.0.97-jre17-temurin-noble
ARG VARIANT=default
RUN cp -r webapps.dist/ROOT webapps.dist/manager webapps/ \
    && if [ "$VARIANT" = open ]; then \
        sed -i '/RemoteAddrValve/,/\/>/d' webapps/manager/META-INF/context.xml \
        && sed -i '/HTML Manager interface/,/<\/security-constraint>/{/<auth-constraint>/,/<\/auth-constraint>/d}' \
            webapps/manager/WEB-INF/web.xml \
        && ! grep -q RemoteAddrValve webapps/manager/META-INF/context.xml; \
    fi
