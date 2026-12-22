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
import { BusinessError } from '@ohos.base';
import UIExtensionContentSession from '@ohos.app.ability.UIExtensionContentSession';
import deviceInfo from '@ohos.deviceInfo';
import Constant from '../common/constant';
import i18n from '@ohos.i18n';
import { KeyCode } from '@ohos.multimodalInput.keyCode';
import { uiMaterial } from '@kit.ArkUI';
import { hdsMaterial } from '@kit.UIDesignKit';

let dmClass: deviceManager.DeviceManager | null;
let TAG = '[DeviceManagerUI:PinDialogCar]==>';
let metaType: number = 11;
const ACTION_CANCEL_PINCODE_DISPLAY: number = 3;
const MSG_CANCEL_PIN_CODE_SHOW: number = 2;

@Component
struct PinCustomDialogCar {
  @State pinCode: string = '';
  @State pinCodeArr: Array<string> = [];
  @State btnColor: ResourceColor = Color.Transparent;
  @State isPC: boolean = false;
  @State isCar: boolean = true;
  @StorageProp('colorMode') colorMode: number = 0;
  @State contentHeight: number = 0;
  @Prop useFallbackBg: boolean = false;
  closeDialog: () => void = () => {};
  private scroller: Scroller = new Scroller();

  cancel() {
    console.log(TAG + 'destruction()');
    try {
      console.log(TAG + 'pin dialog terminateSelf');
      let session = AppStorage.get<UIExtensionContentSession>('pinSession');
      if (session) {
        session.terminateSelf();
      }
    } catch (err) {
      console.log(TAG + 'dialog cancel failed: ' + JSON.stringify(err));
    }
  }

  aboutToAppear() {
    console.log(TAG + 'aboutToAppear execute PinCustomDialog');
    if (AppStorage.get('metaType') != null) {
      metaType = AppStorage.get('metaType') as number;
    }
    this.isPC = Constant.isPC();
    this.isCar = Constant.isCar();
    this.pinCode = AppStorage.get('pinCode') as string;
    if (this.pinCode) {
        this.pinCodeArr = this.pinCode.split('');
    } else {
        console.error(TAG + 'pinCode is undefined or null');
        this.pinCodeArr = [];
    }
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation);
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null');
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (error) {
      console.log(TAG + 'dmClass setUserOperation failed');
    }
  }

  private isTibetanLanguages(): boolean {
    console.info(`${TAG} isTibetanLanguages in`);
    let locale = new Intl.Locale(i18n.System.getSystemLanguage()).toString();
    console.info(`${TAG} isTibetanLanguages: ${locale}`);
    return Constant.TIBETAN_LANGUAGES.includes(locale);
  }

  build() {
    Column() {
    GridRow({
      columns: { xs: 4, sm: 8, md: this.isPC ? 24 : 12 },
      gutter: { x: 4 },
      breakpoints: { value: ['600vp', '840vp'], reference: BreakpointsReference.ComponentSize }
    }) {
      GridCol({ span: { xs: 4, sm: 8, md: this.isPC ? 24 : 12 }, offset: 0 }) {
        Scroll(this.scroller) {
          Column() {
            Flex({ direction: FlexDirection.Row, alignItems: ItemAlign.Center, justifyContent: FlexAlign.Center }) {
              Text($r('app.string.dm_connect_code'))
                .maxFontScale(2)
                .fontSize($r('sys.float.ohos_id_text_size_dialog_tittle'))
                .fontColor($r('sys.color.ohos_id_color_text_primary'))
                .fontWeight(FontWeight.Bold)
                .textAlign(TextAlign.Center)
                .lineHeight(this.isTibetanLanguages() ? 32.5 : 0)
                .width('100%')
                .padding({
                  left: 24,
                  right: 24
                })
            }
            .width('100%')
            .constraintSize({ minHeight: this.isCar ? 24 : 56 })
            .margin({
              top: this.isCar ? 12 : 0,
              bottom: this.isCar ? 0 : (this.isPC ? 16 : 8)
            })

            Row() {
              Flex({ direction: FlexDirection.Row, alignItems: ItemAlign.Center, justifyContent: FlexAlign.Center }) {
                ForEach(this.pinCodeArr, (item: string) => {
                  Flex({ justifyContent: FlexAlign.Center, alignItems: ItemAlign.Center }) {
                    Text(item)
                      .maxFontScale(2)
                      .fontSize($r('sys.float.ohos_id_text_size_headline7'))
                      .fontColor(this.isCar ?
                        (this.colorMode === 0 ? '#E6FFFFFF' : '#E6000000') :
                        $r('sys.color.ohos_id_color_text_primary'))
                      .fontWeight(FontWeight.Medium)
                  }
                  .width(this.isCar ? 15 : '10%')
                  .height(this.isCar ? 32 : '100%')
                  .margin({
                    left: this.isCar ? 12 : 0,
                    right: this.isCar ? 12 : 0
                  })
                })
              }
              .width('100%')
              .height(this.isCar ? 32 : 48)
              .accessibilityText('[n1]' + this.pinCode + '[n0]')
            }
            .width('100%')
            .margin({
              top: this.isCar ? 36 : 0,
              bottom: this.isCar ? 32 : (this.isPC ? 16 : 8)
            })

            Flex({ justifyContent: FlexAlign.Center }) {
              Button($r('app.string.dm_cancel'))
                .maxFontScale(2)
                .fontSize($r('sys.float.ohos_id_text_size_button1'))
                .fontColor(this.isCar ?
                  (this.colorMode === 0 ? '#FF5291FF' : '#FF0A59F7') :
                  $r('sys.color.ohos_id_color_text_primary_activated'))
                .constraintSize({ minHeight: 40 })
                .width(this.isCar ? 408 : '100%')
                .height(this.isCar ? 40 : 57)
                .backgroundColor(this.isCar ?
                  $r('sys.color.comp_background_tertiary') : this.btnColor)
                .defaultFocus(true)
                .onKeyEvent((event?: KeyEvent) => {
                  if (event && event?.keyCode === KeyCode.KEYCODE_HOME && event?.type === KeyType.Down) {
                    console.log(TAG + 'onKeyEvent eventType: ' + event?.type)
                    return;
                  }
                  if (event && event?.keyCode === KeyCode.KEYCODE_HOME && event?.type === KeyType.Up) {
                    console.log(TAG + 'onKeyEvent eventType: ' + event?.type)
                    this.closeDialog();
                    this.cancel();
                    const param: Record<string, Object> = {
                      'META_TYPE': metaType
                    };
                    const jsonStr = JSON.stringify(param);
                    this.setUserOperation(ACTION_CANCEL_PINCODE_DISPLAY, jsonStr);
                  }
                })
                .onClick(() => {
                  this.closeDialog();
                  this.cancel();
                  const param: Record<string, Object> = {
                    'META_TYPE': metaType
                  };
                  const jsonStr = JSON.stringify(param);
                  this.setUserOperation(ACTION_CANCEL_PINCODE_DISPLAY, jsonStr);
                })
                .onHover((isHover?: boolean, event?: HoverEvent): void => {
                  if (this.isCar) {
                    return;
                  }
                  if (isHover) {
                    this.btnColor = $r('sys.color.ohos_id_color_hover');
                  } else {
                    this.btnColor = this.isPC ? $r('sys.color.ohos_id_color_button_normal') : Color.Transparent;
                  }
                })
                .stateStyles({
                  pressed: {
                    .backgroundColor($r('sys.color.ohos_id_color_click_effect'))
                  },
                  normal: {
                    .backgroundColor(this.isCar ?
                      $r('sys.color.comp_background_tertiary') :
                      (this.isPC ? $r('sys.color.ohos_id_color_button_normal') : Color.Transparent))
                  }
                })
            }
            .margin({
              left: 16,
              right: 16,
              bottom: this.isPC ? 24 : 16
            })
          }
          .width('100%')
          .onAreaChange((oldValue: Area, newValue: Area) => {
            this.contentHeight = newValue.height as number;
            console.info(TAG + 'contentHeight=' + this.contentHeight);
          })
        }
        .scrollable(ScrollDirection.Vertical)
        .scrollBar(BarState.Auto)
        .width('100%')
        .height(this.contentHeight > 0 ? this.contentHeight : 'auto')
        .constraintSize({ maxWidth: this.isCar ? 446 : 400, maxHeight: `${300}` })
        .backgroundColor(this.useFallbackBg ? $r('app.color.car_dialog_bg_color') : Color.Transparent)
        .borderRadius(32)
        .clip(true)
        .shadow({ radius: 70, color: '#40000000', offsetX: 0, offsetY: 4 })
      }
    }
    }
    .width('100%')
    .constraintSize({ maxWidth: this.isCar ? 446 : 400 })
  }
}

@Entry
@Component
struct PinDialogCarPage {
  private customDialogId: number = 0;
  @State isNewMaterialSupported: boolean = hdsMaterial.getSystemMaterialTypes().length > 0;

  @Builder
  buildPinDialog() {
    PinCustomDialogCar({
      useFallbackBg: !this.isNewMaterialSupported,
      closeDialog: () => { this.closeDialog(); }
    });
  }

  private openPinDialog(): void {
    try {
      console.log(TAG + 'openCustomDialog start');
      this.getUIContext().getPromptAction().openCustomDialog({
        builder: () => {
          this.buildPinDialog();
        },
        onWillDismiss: (dismissDialogAction: DismissDialogAction) => {
          console.log(TAG + 'onWillDismiss reason: ' + dismissDialogAction.reason);
        },
        alignment: DialogAlignment.Center,
        offset: { dx: 0, dy: -20 },
        width: 446,
        isModal: true,
        maskColor: $r('sys.color.ohos_id_color_mask_thin'),
        systemMaterial: this.isNewMaterialSupported
          ? new uiMaterial.ImmersiveMaterial({ style: uiMaterial.ImmersiveStyle.ULTRA_THICK })
          : undefined,
        backgroundColor: Color.Transparent,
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

  private closeDialog(): void {
    if (this.customDialogId) {
      try {
        this.getUIContext().getPromptAction().closeCustomDialog(this.customDialogId);
      } catch (err) {
        console.log(TAG + 'closeCustomDialog failed: ' + JSON.stringify(err));
      }
      this.customDialogId = 0;
    }
  }

  aboutToAppear() {
    this.initStatue();
    console.log(TAG + 'aboutToAppear execute')
    this.openPinDialog();
  }

  aboutToDisappear() {
    console.log(TAG + 'aboutToDisappear executed')
    this.closeDialog();
    if (dmClass != null) {
      try {
        dmClass.off('uiStateChange')
        try {
          dmClass.release();
        } catch (err) {
          let e: BusinessError = err as BusinessError;
          console.error(TAG + 'release device manager errCode:' + e.code + ',errMessage:' + e.message);
        }
      } catch (error) {
        console.log(TAG + 'dmClass release failed')
      }
      dmClass = null
    }
  }

  initStatue() {
    if (dmClass) {
      console.log(TAG + 'deviceManager exist');
      return;
    }
    deviceManager.createDeviceManager('com.ohos.devicemanagerui.pin',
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
          if (msg === MSG_CANCEL_PIN_CODE_SHOW) {
            this.destruction()
          }
        })
      });
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation)
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null')
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (error) {
      console.log(TAG + 'dmClass setUserOperation failed')
    }
  }

  destruction() {
    console.log(TAG + 'destruction()');
    this.closeDialog();
    try {
      console.log(TAG + 'pin dialog terminateSelf');
      let session = AppStorage.get<UIExtensionContentSession>('pinSession');
      if (session) {
        session.terminateSelf();
      }
    } catch (err) {
      console.log(TAG + 'dialog cancel failed: ' + JSON.stringify(err));
    }
  }

  build() {
    Column() {
    }
  }
}