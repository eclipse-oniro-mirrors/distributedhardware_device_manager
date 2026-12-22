/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import deviceManager from '@ohos.distributedHardware.deviceManager';
import UIExtensionContentSession from '@ohos.app.ability.UIExtensionContentSession';
import deviceInfo from '@ohos.deviceInfo';
import Constant from '../common/constant';
import common from '@ohos.app.ability.common';
import display from '@ohos.display';
import mediaQuery from '@ohos.mediaquery';
import i18n from '@ohos.i18n';
import { KeyCode } from '@ohos.multimodalInput.keyCode';
import window from '@ohos.window';
import { uiMaterial } from '@kit.ArkUI';
import { hdsMaterial } from '@kit.UIDesignKit';

let dmClass: deviceManager.DeviceManager | null;
let TAG = '[DeviceManagerUI:ConfirmDialog]==>';
let metaType: number = 11;
const ACTION_ALLOW_AUTH_ONCE: number = 0;
const ACTION_CANCEL_AUTH: number = 1;
const ACTION_AUTH_CONFIRM_TIMEOUT: number = 2;
const ACTION_ALLOW_AUTH_ALWAYS: number = 6;
const MSG_CANCEL_CONFIRM_SHOW: number = 5;
const DEVICE_TYPE_2IN1: number = 0xA2F;
const DEVICE_TYPE_PC: number = 0x0C;
const CAST_PKG_NAME: string = 'CastEngineService';


@Component
struct ConfirmCustomDialog {
  @State peerCustomDescription: string = '';
  @State peerDeviceName: string = '';
  @State peerDeviceType: number = 0;
  @State secondsNum: number = 30;
  @State times: number = 0;
  @State isAvailableType: boolean = false;
  @State title: string = '';
  @State isServiceBind: boolean = false;
  @State isFoldable: boolean = false;
  @State isFolded: display.FoldStatus = display.FoldStatus.FOLD_STATUS_UNKNOWN;
  @State mLocalHeight: number = 1;
  @State currentOrientation: window.Orientation = window.Orientation.UNSPECIFIED;
  @State marginValue: number = 0;
  @State fontSizeScale: number = AppStorage.get('fontSizeScale') as number;
  @StorageProp('colorMode') @Watch('onColorModeChange') colorMode: number = 0;
  @State fontSize: string = '';
  @Prop useFallbackBg: boolean = false;

  listener: mediaQuery.MediaQueryListener = mediaQuery.matchMediaSync('(orientation: landscape)');

  private updateOrientation() {
    let isPortrait: boolean = mediaQuery.matchMediaSync('(orientation: portrait)').matches;
    this.currentOrientation = isPortrait ? window.Orientation.PORTRAIT : window.Orientation.LANDSCAPE;
    console.info(`currentOrientation: ${this.currentOrientation}`);
  }

  private updateFoldState() {
    try {
      this.isFolded = display.getFoldStatus();
      console.log('fold status:', this.isFolded);
    } catch (err) {
      console.error(`status update failed: ${err.message}`);
    }
  }

  aboutToAppear() {
    try {
      this.isFoldable = display.isFoldable();
    } catch (err) {
      console.error('Failed to get isFoldable:', err);
    }

    try {
      this.isFolded = display.getFoldStatus();
    } catch (err) {
      console.error('Failed to get FoldStatus:', err);
    }

    try {
      this.mLocalHeight = display.getDefaultDisplaySync().height;
    } catch (err) {
      console.error('Failed to get display height:', err);
    }

    this.updateOrientation();

    this.isServiceBind = AppStorage.get('isServiceBind') === true;
    if (AppStorage.get('metaType') != null) {
      metaType = AppStorage.get('metaType') as number;
    }

    if (AppStorage.get('title') != null) {
      this.title = AppStorage.get('title') as string;
    }

    console.log(TAG + 'aboutToAppear execute PinCustomDialog')
    let context = getContext() as common.UIAbilityContext;

    if (context.config?.colorMode !== undefined) {
      AppStorage.setOrCreate('colorMode', context.config.colorMode);
      console.log(TAG + 'init colorMode from context: ' + context.config.colorMode);
    }
    this.fontSizeScale = context.config?.fontSizeScale ?? 1;
    console.log('=-= fontScale:' + this.fontSizeScale);
    this.setMarginValue();

    if (AppStorage.get('deviceName') != null) {
      this.peerDeviceName = AppStorage.get('deviceName') as string;
    }
    let customDescriptionStr: string = AppStorage.get('customDescriptionStr') as string;
    let hostPkgLabel: string = AppStorage.get('hostPkgLabel') as string;
    if (hostPkgLabel === CAST_PKG_NAME) {
      try {
        this.title =
          context.resourceManager.getStringSync($r('app.string.dm_confirm_title_cast').id, this.peerDeviceName);
      } catch (err) {
        console.error('Failed to get confirm title cast string: ' + err);
      }
    } else if (hostPkgLabel != null) {
      try {
        this.title = context.resourceManager.getStringSync($r('app.string.dm_confirm_title_hap').id, hostPkgLabel,
          this.peerDeviceName);
        this.peerCustomDescription = context.resourceManager.getStringSync($r('app.string.dm_confirm_intention').id);
      } catch (err) {
        console.error('Failed to get confirm hap string: ' + err);
      }
      if (customDescriptionStr != undefined && customDescriptionStr != '') {
        this.peerCustomDescription = this.peerDeviceName + customDescriptionStr;
      }
    } else {
      try {
        let titleFirst: string =
          context.resourceManager.getStringSync($r('app.string.dm_connect_device').id, this.peerDeviceName);
        this.title =
          context.resourceManager.getStringSync($r('app.string.dm_is_trust_device').id, titleFirst);
        this.peerCustomDescription = context.resourceManager.getStringSync($r('app.string.dm_confirm_intention').id);
      } catch (err) {
        console.error('Failed to get confirm strings: ' + err);
      }
    }

    if (this.title !== '') {
      this.peerCustomDescription = this.title;
    }

    if (AppStorage.get('deviceType') != null) {
      this.peerDeviceType = AppStorage.get('deviceType') as number;
    }

    this.times = setInterval(() => {
      console.info('devicemanagerui confirm dialog run seconds:' + this.secondsNum);
      this.secondsNum--;
      if (this.secondsNum === 0) {
        clearInterval(this.times);
        this.times = 0;
        const param: Record<string, Object> = {
          'META_TYPE': metaType
        };
        const jsonStr = JSON.stringify(param);
        this.setUserOperation(ACTION_AUTH_CONFIRM_TIMEOUT, jsonStr);
        this.destruction();
        console.info('click cancel times run out');
      }
    }, 1000)
    console.log(TAG + 'deviceInfo.deviceType:' + deviceInfo.deviceType);
    
    this.listener.on('change', () => {
      this.updateOrientation();
      try {
        this.mLocalHeight = display.getDefaultDisplaySync().height;
      } catch (err) {
        console.error('Failed to get display height:', err);
      }
    });
    try {
      display.on('foldDisplayModeChange', () => {
        this.updateFoldState();
      });
    } catch (err) {
      console.error('Failed to register event listener:', err);
    }
  }

  aboutToDisappear() {
    if (this.listener) {
      this.listener.off('change');
    }
    try {
      display.off('foldDisplayModeChange');
    } catch (err) {
      console.error('Failed to remove foldDisplayModeChange listener:', err);
    }
    clearInterval(this.times);
  }

  onColorModeChange(): void {
    console.log(TAG + 'colorMode changed to: ' + this.colorMode);
    this.setMarginValue();
  }

  private buildUserDataJsonStr(): string {
    const jsonStr: string = '{"META_TYPE":' + metaType + '}';
    return jsonStr;
  }

  onAllowOnce() {
    console.log('allow once')
    if (dmClass == null) {
      console.log('createDeviceManager is null')
      return
    }
    const jsonStr = this.buildUserDataJsonStr();
    console.log('allow once' + ACTION_ALLOW_AUTH_ONCE)
    console.log('param:' + jsonStr)
    this.setUserOperation(ACTION_ALLOW_AUTH_ONCE, jsonStr)
    this.destruction()
  }

  onAllowAlways() {
    console.log('allow always')
    if (dmClass == null) {
      console.log('createDeviceManager is null')
      return
    }
    const jsonStr = this.buildUserDataJsonStr();
    console.log('allow always' + ACTION_ALLOW_AUTH_ALWAYS)
    console.log('param:' + jsonStr)
    this.setUserOperation(ACTION_ALLOW_AUTH_ALWAYS, jsonStr)
    this.destruction()
  }

  onCancel() {
    console.log('cancel')
    if (dmClass == null) {
      console.log('createDeviceManager is null')
      return
    }

    console.log('cancel' + ACTION_CANCEL_AUTH)
    const param: Record<string, Object> = {
      'META_TYPE': metaType
    };
    const jsonStr = JSON.stringify(param);
    this.setUserOperation(ACTION_CANCEL_AUTH, jsonStr)
    this.destruction()
  }

  // fontSizeScale means senior mode display magnification scale
  setMarginValue(): void {
    if ((this.fontSizeScale >= 1) && (this.fontSizeScale < 1.75)) {
      if (this.fontSizeScale === 1) {
        this.fontSize = '20vp';
      } else if (this.fontSizeScale === 1.15) {
        this.fontSize = '23vp';
      } else if (this.fontSizeScale === 1.3) {
        this.fontSize = '26vp';
      } else if (this.fontSizeScale === 1.45) {
        this.fontSize = '29vp';
      }
      this.marginValue = 0;
    } else if (this.fontSizeScale === 1.75) {
      this.fontSize = '35vp';
      this.marginValue = 5;
    } else if (this.fontSizeScale === 2) {
      this.fontSize = '40vp';
      this.marginValue = 9;
    } else if (this.fontSizeScale === 3.2) {
      this.fontSize = '40vp';
      this.marginValue = 13;
    }
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation)
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null')
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (err) {
      console.log(TAG + 'dmClass setUserOperation failed')
    }
  }

  destruction() {
    let session = AppStorage.get<UIExtensionContentSession>('ConfirmSession');
    if (session) {
      session.terminateSelf();
    }
  }

  getImages(peerdeviceType: number): Resource {
    console.info('peerdeviceType is ' + peerdeviceType);
    if (peerdeviceType === deviceManager.DeviceType.SPEAKER) {
      this.isAvailableType = true;
      return $r('sys.symbol.soundai_fill');
    } else if (peerdeviceType === deviceManager.DeviceType.PHONE) {
      this.isAvailableType = true;
      return $r('sys.symbol.phone_fill_1');
    } else if (peerdeviceType === deviceManager.DeviceType.TABLET) {
      this.isAvailableType = true;
      return $r('sys.symbol.pad_fill');
    } else if (peerdeviceType === deviceManager.DeviceType.WEARABLE) {
      this.isAvailableType = true;
      return $r('sys.symbol.earphone_case_16896');
    } else if (peerdeviceType === deviceManager.DeviceType.CAR) {
      this.isAvailableType = true;
      return $r('sys.symbol.car_fill');
    } else if (peerdeviceType === deviceManager.DeviceType.TV) {
      this.isAvailableType = true;
      return $r('sys.symbol.smartscreen_fill');
    } else if (peerdeviceType === DEVICE_TYPE_PC) {
      this.isAvailableType = true;
      return $r('sys.symbol.matebook_fill');
    } else if (peerdeviceType === DEVICE_TYPE_2IN1) {
      this.isAvailableType = true;
      return $r('sys.symbol.matebook_fill');
    } else {
      this.isAvailableType = false;
      return $r('sys.symbol.unknown_device_fill');
    }
  }

  @Builder
  Symbol() {
    Shape() {
      Circle()
        .width(32)
        .height(32)
        .fill(this.colorMode === 0 ? '#FF5291FF' : '#FF0A59F7')
      Column() {
        SymbolGlyph(this.getImages(this.peerDeviceType))
          .fontSize('20vp')
          .renderingStrategy(SymbolRenderingStrategy.MULTIPLE_OPACITY)
          .fontColor([$r('sys.color.ohos_id_color_primary_contrary')])
          .offset({ x: 6, y: 6 })
      }
    }
    .visibility(this.isAvailableType ? Visibility.Visible : Visibility.None)
    .margin({ top: 24, bottom: 12 })
  }
  
  private isTibetanLanguages(): boolean {
    console.info(`${TAG} isTibetanLanguages in`);
    let locale = new Intl.Locale(i18n.System.getSystemLanguage()).toString();
    console.info(`${TAG} isTibetanLanguages: ${locale}`);
    return Constant.TIBETAN_LANGUAGES.includes(locale);
  }

  build() {
    GridRow({
      columns: { xs: 4, sm: 8, md: 12 },
      gutter: { x: 4 },
      breakpoints: { value: ['600vp', '840vp'], reference: BreakpointsReference.ComponentSize }
    }) {
      GridCol({ span: { xs: 4, sm: 4, md: 4 }, offset: { sm: 2, md: 4 } }) {
        Column() {
          Scroll() {
            Column() {
              this.Symbol();
          Column() {
            Text(this.peerCustomDescription)
              .textAlign(TextAlign.Center)
              .fontColor($r('app.color.car_dialog_font_primary'))
              .fontWeight(FontWeight.Regular)
              .fontSize(16)
              .width('100%')
              .visibility(this.peerCustomDescription === '' ? Visibility.None : Visibility.Visible)
          }
          .width(392)
          .constraintSize({ minHeight: 42 })
          .margin({
            bottom: 12
          })

          Column() {
            Button($r('app.string.dm_allow_always'))
              .margin({ bottom: 8 })
              .padding({ top: 8, bottom: 8 })
              .onClick(() => {
                this.onAllowAlways();
              })
              .fontColor(this.colorMode === 0 ? '#FF5291FF' : '#FF0A59F7')
              .constraintSize({ minHeight: this.fontSizeScale > 1 ? 56 : 40 })
              .width('100%')
              .stateStyles({
                normal: {
                  .backgroundColor($r('sys.color.comp_background_tertiary'))
                },
                pressed: {
                  .backgroundColor($r('sys.color.ohos_id_color_click_effect'))
                }
              })
            Button($r('app.string.dm_allow_this_time'))
              .margin({ bottom: 8 })
              .padding({ top: 8, bottom: 8 })
              .onClick(() => {
                this.onAllowOnce();
              })
              .fontColor(this.colorMode === 0 ? '#FF5291FF' : '#FF0A59F7')
              .constraintSize({ minHeight: this.fontSizeScale > 1 ? 56 : 40 })
              .width('100%')
              .stateStyles({
                normal: {
                  .backgroundColor($r('sys.color.comp_background_tertiary'))
                },
                pressed: {
                  .backgroundColor($r('sys.color.ohos_id_color_click_effect'))
                }
              })
            Button($r('app.plural.dm_not_allow', this.secondsNum, this.secondsNum))
              .padding({ top: 8, bottom: 8 })
              .fontColor(this.colorMode === 0 ? '#FF5291FF' : '#FF0A59F7')
              .defaultFocus(true)
              .onKeyEvent((event ?: KeyEvent) => {
                if (event && event ?.keyCode === KeyCode.KEYCODE_HOME && event ?.type === KeyType.Down) {
                  console.log(TAG + 'onKeyEvent eventType: ' + event ?.type)
                  return;
                }
                if (event && event ?.keyCode === KeyCode.KEYCODE_HOME && event ?.type === KeyType.Up) {
                  console.log(TAG + 'onKeyEvent eventType: ' + event ?.type)
                  this.onCancel();
                }
              })
              .onClick(() => {
                this.onCancel();
              })
              .constraintSize({ minHeight: this.fontSizeScale > 1 ? 56 : 40 })
              .width('100%')
              .stateStyles({
                normal: {
                  .backgroundColor($r('sys.color.comp_background_tertiary'))
                },
                pressed: {
                  .backgroundColor($r('sys.color.ohos_id_color_click_effect'))
                }
              })
          }
          .width('100%')
          .margin({
            bottom: 16
          })
          }
          .width('100%')
          .padding({ left: 16, right: 16 })
          }
          .scrollable(ScrollDirection.Vertical)
          .scrollBar(BarState.Auto)
          .constraintSize({ maxHeight: (px2vp(this.mLocalHeight) - 28 - 39) * 0.9 })
          .width('100%')
        }
        .backgroundColor(this.useFallbackBg ? $r('app.color.car_dialog_bg_color') : Color.Transparent)
        .borderRadius(32)
        .clip(true)
        .shadow({ radius: 70, color: '#40000000', offsetX: 0, offsetY: 4 })
        .width('100%')
      }
    }
    .constraintSize({ maxWidth: 446, maxHeight: '90%' })
  }
}

@Entry
@Component
struct dialogPlusPage {
  private customDialogId: number = 0;
  @State isNewMaterialSupported: boolean = hdsMaterial.getSystemMaterialTypes().length > 0;

  @Builder
  buildConfirmDialog() {
    ConfirmCustomDialog({ useFallbackBg: !this.isNewMaterialSupported });
  }

  private openConfirmDialog(): void {
    try {
      console.log(TAG + 'openCustomDialog start');
      this.getUIContext().getPromptAction().openCustomDialog({
        builder: () => {
          this.buildConfirmDialog();
        },
        onWillDismiss: (dismissDialogAction: DismissDialogAction) => {
          console.log(TAG + 'onWillDismiss reason: ' + dismissDialogAction.reason);
        },
        alignment: DialogAlignment.Center,
        offset: { dx: 0, dy: 0 },
        isModal: true,
        maskColor: $r('sys.color.ohos_id_color_mask_thin'),
        width: 446,
        backgroundColor: Color.Transparent,
        systemMaterial: this.isNewMaterialSupported
          ? new uiMaterial.ImmersiveMaterial({ style: uiMaterial.ImmersiveStyle.ULTRA_THICK })
          : undefined,
        cornerRadius: 32
      }).then((dialogId: number) => {
        console.log(TAG + 'openCustomDialog success id: ' + dialogId);
        this.customDialogId = dialogId;
      }).catch((err: Error) => {
        console.log(TAG + 'openCustomDialog failed: ' + JSON.stringify(err));
      });
    } catch (err) {
      console.log(TAG + 'openCustomDialog exception: ' + JSON.stringify(err));
    }
  }

  initStatue() {
    if (dmClass) {
      console.log(TAG + 'deviceManager exist')
      return
    }
    deviceManager.createDeviceManager('com.ohos.devicemanagerui.confirm',
      (err: Error, dm: deviceManager.DeviceManager) => {
        if (err) {
          console.log('createDeviceManager err:' + JSON.stringify(err) + ' --fail:' + JSON.stringify(dm))
          return
        }
        dmClass = dm
        dmClass.on('uiStateChange', (data: Record<string, string>) => {
          console.log('uiStateChange executed, dialog closed' + JSON.stringify(data))
          let tmpStr: Record<string, number> = JSON.parse(data.param)
          let msg: number = tmpStr.uiStateMsg as number
          if (msg === MSG_CANCEL_CONFIRM_SHOW) {
            console.log('cancel confirm show.')
            this.destruction()
            return
          }
        })
      })
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation)
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null')
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (err) {
      console.log(TAG + 'dmClass setUserOperation failed')
    }
  }

  onPageShow() {
    console.log('onPageShow')
    this.initStatue()
  }

  destruction() {
    if (this.customDialogId) {
      try {
        this.getUIContext().getPromptAction().closeCustomDialog(this.customDialogId);
      } catch (err) {
        console.log(TAG + 'closeCustomDialog failed: ' + JSON.stringify(err));
      }
      this.customDialogId = 0;
    }
    let session = AppStorage.get<UIExtensionContentSession>('ConfirmSession');
    if (session) {
      session.terminateSelf();
    }
  }

  aboutToDisappear() {
    console.log(TAG + 'aboutToDisappear aboutToDisappear')
    if (dmClass != null) {
      try {
        dmClass.off('uiStateChange');
        dmClass.release();
      } catch (err) {
        console.log('dmClass release failed')
      }
      dmClass = null
    }
  }

  build() {
    Column() {
    }
  }

  aboutToAppear(): void {
    console.log(TAG + 'dialogPlusPage aboutToAppear, open confirm dialog');
    this.openConfirmDialog();
  }
}
