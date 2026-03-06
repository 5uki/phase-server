import { Hono } from "hono";
import type { AppEnv } from "../types";

const sessions = new Hono<AppEnv>();

export default sessions;
