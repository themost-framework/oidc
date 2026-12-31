import {Application} from 'express';
import {ExpressDataApplication} from '@themost/express';

export declare interface ApplicationWithDataApplication extends Application {
    getDataApplication(): ExpressDataApplication;
}

export declare function getApplication(): ApplicationWithDataApplication;