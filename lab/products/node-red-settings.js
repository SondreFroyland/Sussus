// Node-RED of the lab (compose.d/programs.yml). It asks for a login only while the file
// /data/login exists: the integration test makes it between two scans and restarts Node-RED.
const fs = require("fs");

module.exports = {
    flowFile: "flows.json",
    // No call home: the lab has no route out.
    telemetry: { enabled: false, updateNotification: false },
    ...(fs.existsSync("/data/login") && {
        adminAuth: {
            type: "credentials",
            users: [
                {
                    username: "labadmin",
                    // bcrypt of "lab-only-not-a-secret"
                    password: "$2a$08$nCl9cPTXKjofjwmhEQKgxuz3o9peagdg5GPg1vCJgjEs1tlkFeq6e",
                    permissions: "*",
                },
            ],
        },
    }),
};
