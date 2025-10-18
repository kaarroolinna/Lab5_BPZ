const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const fs = require('fs');
const uuid = require('uuid');
const onFinished = require('on-finished');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');
const CryptoJS = require('crypto-js');

const app = express();
const port = 3000;
const SESSION_KEY = 'Authorization';

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

class Session {
    #sessions = {}

    constructor() {
        try {
            this.#sessions = fs.readFileSync('./sessions.json', 'utf8');
            this.#sessions = JSON.parse(this.#sessions.trim());
        } catch (e) {
            this.#sessions = {};
        }
    }

    #storeSessions() {
        fs.writeFileSync('./sessions.json', JSON.stringify(this.#sessions), 'utf-8');
    }

    set(key, value = {}) {
        this.#sessions[key] = value;
        this.#storeSessions();
    }

    get(key) {
        return this.#sessions[key];
    }

    init(res) {
        const sessionId = uuid.v4();
        this.set(sessionId);
        return sessionId;
    }

    destroy(req, res) {
        const sessionId = req.sessionId;
        delete this.#sessions[sessionId];
        this.#storeSessions();
    }
}

const sessions = new Session();

app.use((req, res, next) => {
    let currentSession = {};
    let sessionId = req.get(SESSION_KEY);

    if (sessionId) {
        currentSession = sessions.get(sessionId) || {};
        if (!sessions.get(sessionId)) {
            sessionId = sessions.init(res);
        }
    } else {
        sessionId = sessions.init(res);
    }

    req.session = currentSession;
    req.sessionId = sessionId;

    onFinished(req, () => {
        sessions.set(sessionId, req.session);
    });

    next();
});

const client = jwksClient({
    jwksUri: 'https://dev-sw53tnm1h1qwf4dc.us.auth0.com/.well-known/jwks.json'
});

function getKey(header, callback) {
    client.getSigningKey(header.kid, function(err, key) {
        if (err) return callback(err);
        const signingKey = key.getPublicKey();
        callback(null, signingKey);
    });
}

function verifyJWT(token) {
    return new Promise((resolve, reject) => {
        jwt.verify(token, getKey, {}, (err, decoded) => {
            if (err) return reject(err);
            if (decoded.data) {
                const bytes = CryptoJS.AES.decrypt(decoded.data, 'secret-key');
                decoded.data = JSON.parse(bytes.toString(CryptoJS.enc.Utf8));
            }

            resolve(decoded);
        });
    });
}

app.get('/', async (req, res) => {
    if (req.session.token) {
        const timeLeft = req.session.expires - Date.now();

        if (timeLeft < 5 * 60 * 1000) {
            try {
                const refreshResponse = await axios.post('https://dev-sw53tnm1h1qwf4dc.us.auth0.com/oauth/token', {
                    grant_type: "refresh_token",
                    client_id: "O5xEFixNvxdBsYEeHXAvDyR8r84O1Eyc",
                    client_secret: "9iFdCvXtm5_td8nr71_kvuRx6ct-YFUiiL-JLOgVry7bSqk7Rlp314GOnZMEijLb",
                    refresh_token: req.session.refresh_token
                });
                req.session.token = refreshResponse.data.access_token;
            } catch (e) {
                console.log("Refresh failed:", e.message);
            }
        }

        return res.json({ message: "Authenticated via Auth0" });
    }

    res.sendFile(path.join(__dirname, '/index.html'));
});

app.post('/api/login', async (req, res) => {
    const { login, password } = req.body;

    try {
        const response = await axios.post('https://dev-sw53tnm1h1qwf4dc.us.auth0.com/oauth/token', {
            grant_type: "http://auth0.com/oauth/grant-type/password-realm",
            username: login,
            password: password,
            audience: "https://dev-sw53tnm1h1qwf4dc.us.auth0.com/api/v2/",
            client_id: "O5xEFixNvxdBsYEeHXAvDyR8r84O1Eyc",
            client_secret: "9iFdCvXtm5_td8nr71_kvuRx6ct-YFUiiL-JLOgVry7bSqk7Rlp314GOnZMEijLb",
            realm: "Username-Password-Authentication"
        }, {
            headers: { "content-type": "application/json" }
        });

        const { access_token, expires_in } = response.data;

        const payload = {
            username: login,
            data: CryptoJS.AES.encrypt(JSON.stringify({ role: 'user' }), 'secret-key').toString()
        };

        const token = jwt.sign(payload, 'secret-key', { algorithm: 'HS256', expiresIn: '1h' });

        req.session.token = token;
        req.session.expires = Date.now() + expires_in * 1000;

        res.json({
            token: req.sessionId,
            access_token,
            expires_in
        });
    } catch (error) {
        console.error(error.response?.data || error.message);
        res.status(401).json({ message: "Auth0 login failed" });
    }
});

app.get('/protected', async (req, res) => {
    let token = req.session?.token;

    if (!token && req.headers.authorization) {
        const authHeader = req.headers.authorization;
        if (authHeader.startsWith('Bearer ')) {
            token = authHeader.split(' ')[1];
        }
    }
    if (!token) {
        return res.status(401).send('No token');
    }
    try {
        const decoded = await verifyJWT(token);
        res.json({ message: 'Access granted', user: decoded });
    } catch (err) {
        res.status(401).send('Invalid token');
    }
});

app.post('/api/register', async (req, res) => {
    const { email, password } = req.body;

    try {
        const response = await axios.post(
            "https://dev-sw53tnm1h1qwf4dc.us.auth0.com/api/v2/users",
            {
                email,
                connection: "Username-Password-Authentication",
                password
            },
            {
                headers: {
                    "Authorization": `Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjhsLWdUQ3FWa3REaUM1bGIxbWFxWiJ9.eyJpc3MiOiJodHRwczovL2Rldi1zdzUzdG5tMWgxcXdmNGRjLnVzLmF1dGgwLmNvbS8iLCJzdWIiOiJPNXhFRml4TnZ4ZEJzWUVlSFhBdkR5UjhyODRPMUV5Y0BjbGllbnRzIiwiYXVkIjoiaHR0cHM6Ly9kZXYtc3c1M3RubTFoMXF3ZjRkYy51cy5hdXRoMC5jb20vYXBpL3YyLyIsImlhdCI6MTc2MDc5OTYzNiwiZXhwIjoxNzYwODg2MDM2LCJzY29wZSI6InJlYWQ6dXNlcnMgdXBkYXRlOnVzZXJzIGNyZWF0ZTp1c2VycyByZWFkOnJvbGVzIGNyZWF0ZTpyb2xlcyBjcmVhdGU6cm9sZV9tZW1iZXJzIiwiZ3R5IjoiY2xpZW50LWNyZWRlbnRpYWxzIiwiYXpwIjoiTzV4RUZpeE52eGRCc1lFZUhYQXZEeVI4cjg0TzFFeWMifQ.kR7Hvf-VncRCKxZ-7U_hR9dHYKy6lNZMqkY2EYxw9hMR9AH6KSS4tRzblnNlcUOIGfeYUh87su2hubyw5d9dogeQ-w_Sodpg7_-CSu-ZWfDLvV2M8IrqFNUbMnZtydY72w7r-8eK0kgQxIibIOb3ffPBv1n_McTH7PxAehJpTvY_o6YK-h-1FfmiAUbvkMyxluEyG2P7tSugPKgoZ83OeSK-2RxmuAR3q9d4KsXleXRj4p_subCBAU-P4nLkgZhGseyIQN5oROfgxcDdIUam1oA_nW4qGsSj1vCbOU9s34V7cMi-WdAM8PdF7v0NbE4jEJmqhTpZNo4EJ8H7-UIrew`,
                    "Content-Type": "application/json"
                }
            }
        );

        res.json(response.data);
    } catch (error) {
        console.error(error.response?.data || error.message);
        res.status(400).json({ message: "Registration failed" });
    }
});

app.listen(port, () => {
    console.log(`Server listening on port ${port}`);
});
