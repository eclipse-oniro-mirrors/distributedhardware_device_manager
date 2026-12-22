/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import UIExtensionAbility from '@ohos.app.ability.UIExtensionAbility'
import UIExtensionContentSession from '@ohos.app.ability.UIExtensionContentSession'
import Want from '@ohos.app.ability.Want';
import deviceInfo from '@ohos.deviceInfo';
import { Configuration } from '@ohos.app.ability.Configuration';
const TAG: string = '[DeviceManagerUI:Confirm]==>'

export default class ConfirmUIExtAbility extends UIExtensionAbility {
    onSessionCreate(want: Want, session: UIExtensionContentSession) {
        console.log(TAG, `UIExtAbility onSessionCreate`)
        const config = this.context.config;
        if (config) {
            AppStorage.setOrCreate('fontSizeScale', config.fontSizeScale);
            if (config.colorMode !== undefined) {
                AppStorage.setOrCreate('colorMode', config.colorMode);
                console.info(TAG, `onSessionCreate init colorMode: ${config.colorMode}`);
            }
        }
        AppStorage.setOrCreate('deviceName', '');
        AppStorage.setOrCreate('appOperationStr', '');
        AppStorage.setOrCreate('customDescriptionStr', '');
        AppStorage.setOrCreate('hostPkgLabel', '');
        AppStorage.setOrCreate('appUserData', '');
        AppStorage.setOrCreate('serviceUserData', '');
        AppStorage.setOrCreate('title', '');
        AppStorage.setOrCreate('isProxyBind', false);
        AppStorage.setOrCreate('isServiceBind', false);
        AppStorage.setOrCreate('deviceType', -1);
        AppStorage.setOrCreate('metaType', 11);
        if (want.parameters == undefined) {
            return;
        }
        if (want.parameters.deviceName !== undefined) {
            AppStorage.setOrCreate('deviceName', want.parameters.deviceName);
        }
        if (want.parameters.appOperationStr !== undefined) {
            AppStorage.setOrCreate('appOperationStr', want.parameters.appOperationStr);
        }
        if (want.parameters.customDescriptionStr !== undefined) {
            AppStorage.setOrCreate('customDescriptionStr', want.parameters.customDescriptionStr);
        }
        if (want.parameters.deviceType !== undefined) {
            AppStorage.setOrCreate('deviceType', want.parameters.deviceType);
        }
        if (want.parameters.hostPkgLabel !== undefined) {
            AppStorage.setOrCreate('hostPkgLabel', want.parameters.hostPkgLabel);
        }
        if (want.parameters.isProxyBind !== undefined) {
            AppStorage.setOrCreate('isProxyBind',
                want.parameters.isProxyBind === true || want.parameters.isProxyBind === 'true');
        }
        if (want.parameters.appUserData !== undefined) {
            AppStorage.setOrCreate('appUserData', want.parameters.appUserData);
        }
        if (want.parameters.isServiceBind !== undefined) {
            AppStorage.setOrCreate('isServiceBind',
                want.parameters.isServiceBind === true || want.parameters.isServiceBind === 'true');
        }
        if (want.parameters.title !== undefined) {
            AppStorage.setOrCreate('title', want.parameters.title);
        }
        if (want.parameters.serviceUserData !== undefined) {
            AppStorage.setOrCreate('serviceUserData', want.parameters.serviceUserData);
        }
        if (want.parameters.metaType != undefined) {
            AppStorage.setOrCreate('metaType', want.parameters.metaType);
        }
        let param: Record<string, UIExtensionContentSession> = {
            'session': session
        }
        let storage: LocalStorage = new LocalStorage(param);
        if (deviceInfo.deviceType === 'wearable') {
            session.loadContent('pages/ConfirmDialogWearable', storage);
        } else if (deviceInfo.deviceType === 'tv') {
            session.loadContent('pages/ConfirmDialogTv', storage);
        } else if (deviceInfo.deviceType === 'car') {
            session.loadContent('pages/ConfirmDialogCar', storage);
        } else {
            session.loadContent('pages/ConfirmDialog', storage);
        }
        session.setWindowBackgroundColor('#00000000');
        let extensionHostWindow = session.getUIExtensionHostWindowProxy();
        extensionHostWindow.hideNonSecureWindows(true);
        session.setWindowPrivacyMode(true);
        AppStorage.setOrCreate('ConfirmSession', session);
    }

    onSessionDestroy(session: UIExtensionContentSession) {
        let extensionHostWindow = session.getUIExtensionHostWindowProxy();
        extensionHostWindow.hideNonSecureWindows(false);
        console.log(TAG, `UIExtAbility onSessionDestroy`)
    }

    onConfigurationUpdate(newConfig: Configuration): void {
        AppStorage.setOrCreate('fontSizeScale', newConfig.fontSizeScale);
        if (newConfig.colorMode !== undefined) {
            AppStorage.setOrCreate('colorMode', newConfig.colorMode);
        }
        console.info('test_log',
            `onConfigurationUpdate fontSizeScale: ${newConfig.fontSizeScale}, colorMode: ${newConfig.colorMode}`);
    }
}
