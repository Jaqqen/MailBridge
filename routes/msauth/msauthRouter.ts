import type {NextFunction, Request, Response} from 'express';

import express from 'express';
import {body, Result, validationResult} from "express-validator";
import {loginNameHintField} from "./msauthRouterField.ts";
import {Path} from "./msauthRouterPaths.ts";


const router: express.Router = express.Router();
const routeView:string = 'msauth';
const formFields = {
    loginNameHintField,
}

router.get(Path.relativeEntry, (req, res) => {
    res.render(routeView, {...formFields, loginHints: req.session.loginHints ?? []});
});

router.post(Path.relativeEntry,
    [
        body(formFields.loginNameHintField).isEmail()
            .normalizeEmail()
            .withMessage("Must be a valid email address")
    ],
    (req: Request, res: Response, next: NextFunction) => {
        const errResult: Result = validationResult(req);
        const emailLoginName = req.body[formFields.loginNameHintField];
        if (!errResult.isEmpty()) {
            res.status(400).json({errors: errResult.array(), input: emailLoginName});
            return;
        }

        req.session.loginHints ??= [];
        req.session.loginHints.push(emailLoginName);
        req.session.save((error) => {
            if (error) {
                next(error);
                return;
            }
            res.redirect(Path.fullRoot);
        });
    });

export default router;
