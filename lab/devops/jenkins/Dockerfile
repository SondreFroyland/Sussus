# Jenkins LTS without plugins. The setup wizard is skipped and lab-security.groovy
# sets a local user database and "logged-in users can do anything"; the
# environment variable LAB_ANONYMOUS_READ decides whether anonymous users may read.
FROM jenkins/jenkins:2.580.3-lts-jdk21
ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false -Xmx384m"
COPY lab-security.groovy /usr/share/jenkins/ref/init.groovy.d/lab-security.groovy
