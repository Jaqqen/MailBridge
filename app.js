import createError from 'http-errors';
import express from 'express';
import path from 'path';
import cookieParser from 'cookie-parser';
import logger from 'morgan';
import expressLayouts from 'express-ejs-layouts';

import indexRouter from './routes/index.js';
import usersRouter from './routes/users.js';
import msauthRouter from "./routes/msauth/msauthRouter.ts";
import {Path} from "./routes/msauth/msauthRouterPaths.ts";
import {loadSessionSecret} from './auth/config/sessionSecret.ts';
import {createSessionMiddleware} from './auth/session.ts';
import {View} from './views/viewNames.ts';

const app = express();

// requests arrive via the local reverse proxy, which terminates TLS
app.set('trust proxy', 'loopback');

// view engine setup
app.set('views', path.join(import.meta.dirname, 'views'));
app.set('view engine', 'ejs');
app.set('layout', View.layout);
app.use(expressLayouts);

// The Microsoft callback query contains a one-time authorization code.
logger.token('url', req => req.originalUrl.split('?')[0]);
app.use(logger('dev'));
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static(path.join(import.meta.dirname, 'public')));

app.use('/', indexRouter);
app.use('/users', usersRouter);
app.use(Path.fullRoot, createSessionMiddleware(loadSessionSecret(process.env)), msauthRouter);

// catch 404 and forward to error handler
app.use(function(req, res, next) {
  next(createError(404));
});

// error handler
app.use(function(err, req, res, next) {
  // set locals, only providing error in development
  res.locals.message = err.message;
  res.locals.error = req.app.get('env') === 'development' ? err : {};

  // render the error page
  res.status(err.status || 500);
  res.render(View.error);
});

export default app;
