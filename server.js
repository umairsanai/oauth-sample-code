import express from 'express';
import cookieParser from 'cookie-parser';
import * as client from 'openid-client'; // Import everything as client
import dotenv from 'dotenv';

dotenv.config();
// setTimeout(console.clear, 500);

const app = express();
app.use(cookieParser(process.env.COOKIE_SECRET));

let config;
let tokens;

// v6 handles discovery and configuration in one shot
try {
    config = await client.discovery(
        new URL(process.env.ISSUER_URL),
        process.env.CLIENT_ID,
        process.env.CLIENT_SECRET
    );
} catch (err) {
    console.error(err);
    process.exit(-1);
}

app.listen(process.env.PORT || 3000, () => {
    console.log(`🚀 Server running....`);
});

// --- LOGIN ---
app.get('/login', async (req, res) => {
    // New v6 random string helpers
    const code_verifier = client.randomPKCECodeVerifier();
    const code_challenge = await client.calculatePKCECodeChallenge(code_verifier);
    const state = client.randomState();

    res.cookie('oauth_state', state, { httpOnly: true });
    res.cookie('oauth_cv', code_verifier, { httpOnly: true });

    // Build the URL using the functional builder
    const authorizationUrl = client.buildAuthorizationUrl(config, {
        redirect_uri: process.env.REDIRECT_URI,
        scope: 'openid email profile',
        code_challenge,
        code_challenge_method: 'S256',
        state
    });

    res.redirect(authorizationUrl.href);
});

// --- CALLBACK ---
app.get('/callback', async (req, res) => {
    const savedState = req.cookies.oauth_state;
    const savedCodeVerifier = req.cookies.oauth_cv;
    
    res.clearCookie('oauth_state');
    res.clearCookie('oauth_cv');

    try {
        // Reconstruct the incoming URL string to parse the query parameters
        const currentUrl = new URL(`${req.protocol}://${req.get('host')}${req.originalUrl}`);

        console.log(
                `${req.protocol}`, "\n\n", 
                `${req.get('host')}`, "\n\n", 
                `${req.originalUrl}`, "\n\n",
                currentUrl
        );

        // Execute the code grant trade directly
        tokens = await client.authorizationCodeGrant(config, currentUrl, {
            pkceCodeVerifier: savedCodeVerifier,
            expectedState: savedState
        });

        console.log('🎟️ Tokens received:', tokens);
        
        // Fetch data
        const userinfoResponse = await client.fetchProtectedResource(
            config,
            tokens.access_token,
            new URL('https://www.googleapis.com/oauth2/v3/userinfo')
        );
        const userinfo = await userinfoResponse.json();

        res.send(`
            <h1>Login Successful!</h1>
            <h3>Welcome, ${userinfo.name}</h3>
            <p>Email: ${userinfo.email}</p>
            <img src="${userinfo.picture}" alt="Profile Picture" />
            <br/><br/>
            <a href="/logout">Logout</a>
        `);
    } catch (error) {
        console.error(error);
        res.status(500).send('Authentication Failed');
    }
});

app.get("/tokens", (req, res) => {
    res.json(tokens);
});

app.get("/profile", async (req, res) => {
     const userinfoResponse = await client.fetchProtectedResource(
        config,
        tokens.access_token,
        new URL('https://www.googleapis.com/oauth2/v3/userinfo')
    );
    const userinfo = await userinfoResponse.json();

    res.send(`
        <h1>Login Successful!</h1>
        <h3>Welcome, ${userinfo.name}</h3>
        <p>Email: ${userinfo.email}</p>
        <img src="${userinfo.picture}" alt="Profile Picture" />
        <br/><br/>
        <a href="/logout">Logout</a>
    `);
});