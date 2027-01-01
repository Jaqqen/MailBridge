import express from 'express';
import {View} from '../views/viewNames.ts';

const router = express.Router();

/* GET home page. */
router.get('/', function(req, res, next) {
  res.render(View.index, { title: 'Express' });
});

export default router;
