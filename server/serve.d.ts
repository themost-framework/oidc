import {Application} from 'express';
import {Server} from 'http';

export declare function serveApplication(app: Application, port?: number, host?: string): Promise<void>;

export declare function getServerAddress(server: Server): string;