import express from 'express';
import type {Request, Response} from 'express';
import {body, validationResult} from 'express-validator';
import {createLoginRequest, exchangeLoginCode} from '../../auth/interactiveLogin.ts';
import {loadAuthConfig} from '../../auth/msauthConfig.ts';
import {consumePendingLogin, saveAuthenticatedAccount, savePendingLogin} from '../../auth/session.ts';
import {View} from '../../views/viewNames.ts';
import {loginNameHintField} from './msauthRouterField.ts';
import {Path} from './msauthRouterPaths.ts';

function renderLogin(req: Request, res: Response, error?: string) {
    // TODO: Show the authenticated username from the MSAL cache. The email
    // submitted on the form can differ from the account selected at Microsoft.
    res.render(View.msauth, {loginNameHintField, signedIn: Boolean(req.session.account), error});
}

export function createMsAuthRouter(loadConfig = loadAuthConfig, cacheDirectory?: string) {
    const router = express.Router();

    router.use((_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.set('Referrer-Policy', 'no-referrer');
        next();
    });

    router.get(Path.relativeEntry, (req, res) => renderLogin(req, res));

    const validateEmail = body(loginNameHintField).isString().isEmail().bail().trim();
    router.post(Path.relativeEntry, validateEmail, async (req: Request, res: Response) => {
        if (!validationResult(req).isEmpty()) {
            return renderLogin(req, res.status(400), 'Enter a valid email address.');
        }
        if (!req.secure) {
            return renderLogin(req, res.status(400), 'Use HTTPS to sign in.');
        }

        let config;
        try {
            config = loadConfig();
        } catch {
            return renderLogin(req, res.status(503), 'Microsoft sign-in is not configured.');
        }

        try {
            const login = await createLoginRequest(config, req.body[loginNameHintField]);
            // Finish saving before the browser can return with the authorization code.
            await savePendingLogin(req, login.parameters);
            res.redirect(303, login.url);
        } catch {
            renderLogin(req, res.status(502), 'Could not start Microsoft sign-in. Please try again.');
        }
    });

    router.get(Path.relativeCallback, async (req, res) => {
        if (!req.secure) {
            return renderLogin(req, res.status(400), 'Use HTTPS to sign in.');
        }
        try {
            const {state, code, error} = req.query;
            // A denial of consent also ends the matching sign-in attempt.
            // Check and consume its state before handling either outcome.
            const pending = await consumePendingLogin(req, state);
            if (!pending) {
                return renderLogin(req, res.status(400), 'Invalid or expired sign-in. Please start again.');
            }
            if (error !== undefined || typeof code !== 'string' || !code.trim()) {
                return renderLogin(req, res.status(400), 'Microsoft sign-in was not completed. Please try again.');
            }

            const account = await exchangeLoginCode(loadConfig(), code, pending, cacheDirectory);
            await saveAuthenticatedAccount(req, account);
            res.redirect(303, Path.fullRoot);
        } catch {
            renderLogin(req, res.status(502), 'Could not complete Microsoft sign-in. Please try again.');
        }
    });

    return router;
}

export default createMsAuthRouter();
