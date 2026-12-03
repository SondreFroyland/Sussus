// Lab only. Runs at the end of Jenkins initialization (init.groovy.d).
import hudson.model.FreeStyleProject
import hudson.model.User
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy
import hudson.security.HudsonPrivateSecurityRealm
import jenkins.model.Jenkins

def jenkins = Jenkins.get()
def realm = new HudsonPrivateSecurityRealm(false, false, null)
if (User.getById('labadmin', false) == null) {
    realm.createAccount('labadmin', 'lab-only-not-a-secret')
}
jenkins.setSecurityRealm(realm)
def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
strategy.setAllowAnonymousRead(System.getenv('LAB_ANONYMOUS_READ') == 'true')
jenkins.setAuthorizationStrategy(strategy)
if (jenkins.getItem('lab-planted') == null) {
    jenkins.createProject(FreeStyleProject, 'lab-planted')
}
jenkins.save()
